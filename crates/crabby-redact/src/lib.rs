//! Shared foundation secret-shape redactor for every Crabby
//! display, agent and export sink.
//!
//! One canonical engine replaces the per-crate copies that
//! diverged across login, lock, services, firewall, recovery
//! and diskmgr (each Remy round found shapes one copy caught
//! and another leaked). Consumers migrate one crate per PR,
//! deleting their local engine; crate-specific keys are added
//! through [`Redactor::with_extra_keys`], never by forking.
//!
//! Semantics (the conformance corpus in the tests is the
//! contract):
//!
//! - Marker is `[redacted]`, idempotent, and never trusted: a
//!   planted marker in credential position does not shield a
//!   following or glued secret.
//! - Redact before cap: [`redact_capped`] judges shapes on a
//!   wide window (`cap + 4096`, bounded) and only then caps,
//!   with a shrinkage guard so redaction cannot pull an
//!   unmatched tail fragment into the cap.
//! - Matching runs on a normalised view (fullwidth/math/
//!   circled/homoglyph folding, percent decoding repeated,
//!   HTML entities, `\uXXXX`/`\xXX` escapes) while untouched
//!   text is preserved exactly.
//! - Separator-joined and buried-separator keys
//!   (`password/…`, `password(…)`, `Digest:response=…`),
//!   glued keys (`passwordSECRET`), any-separator userinfo,
//!   Digest parameter context, passphrase continuation to a
//!   delimiter, and quote-stack nesting are all covered.
//! - Bounded and linear: every match attempt has bounded
//!   lookahead and token scans are capped, so hostile text
//!   cannot make redaction quadratic. Uncapped [`redact`]
//!   scans at most [`MAX_SCAN_CHARS`] characters and marks
//!   truncation with an ellipsis rather than presenting a
//!   prefix as the whole text.
//!
//! Honest limits: redaction is heuristic. A bare secret with
//! no key, scheme or opaque shape can stand (a letters-only
//! token under 64 chars, a short implicit value such as
//! `password abc`, and status/stopword values such as
//! `password hidden` stand by design — the stopword list is
//! policy, pinned in the innocent corpus), and prose after
//! a credential on the same line is over-redacted by design
//! (fail closed; consumption stops at the original newline).
//! IBAN/payment-card/SSN shapes are recognised only when
//! their checksum/range validation passes, so a mistyped
//! number can stand. Encoding recognition is bounded:
//! percent decoding repeats, entity collapsing repeats up
//! to three passes, and named entities cover the separator/
//! quote/space set plus `&Tab;`/`&NewLine;` — deeper or
//! exotic encodings can stand. Ordinary assigned letters
//! and decimal digits are word/count material, not wrapper
//! glyphs, so a secret spelled as an ordinary word with
//! only ordinary letters around it can stand. This is a
//! display/export safety net, not a substitute for never
//! logging secrets.

/// Hard bound on characters scanned by uncapped [`redact`].
/// [`contains_secret`] fails closed (returns `true`) when
/// the input exceeds this bound, since the unscanned tail
/// was never judged.
pub const MAX_SCAN_CHARS: usize = 65_536;

/// Hard bound on input scanned by the single-line sanitiser.
const MAX_SANITIZE_SCAN_CHARS: usize = 8_192;

/// Bounds on consumer extra keys (see
/// [`Redactor::with_extra_keys`]).
pub const MAX_EXTRA_KEYS: usize = 256;
pub const MAX_EXTRA_KEY_CHARS: usize = 128;
pub const MAX_EXTRA_KEYS_EXAMINED: usize = 4_096;
pub const MAX_EXTRA_KEY_RAW_CHARS: usize = 1_024;

/// Per-call matching context: consumer extra keys plus
/// whether the text carries Digest-auth context (which makes
/// otherwise-innocent parameter names sensitive).
struct Ctx<'a> {
    extra_keys: &'a [String],
    /// Longest admitted extra key, in normalised
    /// characters: phrase caps derive from it so a short
    /// extra key does not widen every boundary scan.
    max_extra_key_chars: usize,
    digest_context: bool,
}

/// A redactor with optional crate-specific extra keys.
///
/// Extra keys are normalised the same way as built-in keys
/// (case folded, separators removed), so `"mount-password"`,
/// `"mount_password"` and `"mountPassword"`-style spellings
/// of the same key all match. Keys containing `password` or
/// `passphrase` get passphrase (to-delimiter) consumption;
/// others get single-token consumption.
#[derive(Clone, Default)]
pub struct Redactor {
    extra_keys: Vec<String>,
    max_extra_key_chars: usize,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Key names are consumer configuration, not secrets,
        // but a redaction crate should not echo its policy
        // into logs by default: count only.
        f.debug_struct("Redactor")
            .field("extra_keys", &self.extra_keys.len())
            .finish()
    }
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Redactor that also treats `keys` as secret keys.
    /// Keys that normalise to fewer than four characters
    /// are ignored: a short extra key would turn ordinary
    /// words into glued secrets (built-in short keys such
    /// as `pin`/`otp`/`psk` are already covered). The key
    /// set is bounded (at most [`MAX_EXTRA_KEYS`] keys of
    /// at most [`MAX_EXTRA_KEY_CHARS`] normalised
    /// characters, duplicates collapsed): every word of
    /// every scanned text is checked against every extra
    /// key, so an uncapped injected key list would make
    /// redaction quadratic in (keys × text) and a single
    /// megabyte key would be normalised and retained
    /// whole. Keys past the bounds are ignored, like
    /// too-short keys: this ignore (rather than a
    /// redact-more fallback) is the deliberate pinned
    /// policy, so callers needing a key protected must
    /// keep it within the bounds. At most
    /// [`MAX_EXTRA_KEYS_EXAMINED`] keys are examined and
    /// at most [`MAX_EXTRA_KEY_RAW_CHARS`] raw characters
    /// per key, so separator-heavy or rejected-key floods
    /// are not walked whole. The matcher honours the full
    /// admitted bound: a key of up to
    /// [`MAX_EXTRA_KEY_CHARS`] normalised characters
    /// matches end to end, multibyte included, however
    /// its spelling splits into words and whatever
    /// separator characters join them (`vault/ref`,
    /// `vault~ref`, `vault ref`, `vault:ref` and
    /// `vault=ref` are the same key);
    /// text separator runs of any length join likewise,
    /// since runs are disjoint and scanning one stays
    /// linear in the text.
    pub fn with_extra_keys(keys: &[&str]) -> Self {
        let mut r = Self::new();
        for k in keys.iter().take(MAX_EXTRA_KEYS_EXAMINED) {
            if r.extra_keys.len() >= MAX_EXTRA_KEYS {
                break;
            }
            // Bound both scans: raw characters examined
            // (separator floods stop early) and normalised
            // characters retained (over-cap keys ignored
            // without walking the rest). A key past the raw
            // bound is ignored whole, never admitted as its
            // truncated prefix: the bounded probe below
            // checks only whether a character exists past
            // the window, without walking the rest.
            if k.chars().nth(MAX_EXTRA_KEY_RAW_CHARS).is_some() {
                continue;
            }
            let normalized: String = k
                .chars()
                .take(MAX_EXTRA_KEY_RAW_CHARS)
                .map(fold_char)
                .filter(|c| c.is_alphanumeric())
                .take(MAX_EXTRA_KEY_CHARS + 1)
                .collect();
            // Judge character counts, not bytes: a
            // multibyte key within the documented character
            // bound must be kept, and a short multibyte key
            // must not pass the minimum on byte length.
            let chars = normalized.chars().count();
            if chars < 4 || chars > MAX_EXTRA_KEY_CHARS || r.extra_keys.contains(&normalized) {
                continue;
            }
            r.max_extra_key_chars = r.max_extra_key_chars.max(chars);
            r.extra_keys.push(normalized);
        }
        r
    }

    fn ctx(&self, text: &str) -> Ctx<'_> {
        Ctx {
            extra_keys: &self.extra_keys,
            max_extra_key_chars: self.max_extra_key_chars,
            digest_context: has_digest_context(text),
        }
    }

    /// Redact secret shapes in `text`. Hostile format
    /// characters are stripped (joining split keys);
    /// whitespace and newlines are preserved. Scans at most
    /// [`MAX_SCAN_CHARS`] characters.
    pub fn redact(&self, text: &str) -> String {
        let (clean, truncated) = sanitize_preserve(text, MAX_SCAN_CHARS);
        let mut out = redact_secrets(&clean, &self.ctx(&clean));
        if truncated {
            out.push('\u{2026}');
        }
        out
    }

    /// Redact, then cap at `cap` characters (ellipsis when
    /// truncated). Shapes are judged on a wide window first,
    /// so a secret straddling the cap is never shown in part
    /// and shrinkage cannot pull an unmatched fragment in.
    pub fn redact_capped(&self, text: &str, cap: usize) -> String {
        if cap == 0 {
            return String::new();
        }
        let wide_chars = cap.saturating_add(4_096).clamp(512, MAX_SCAN_CHARS);
        let (wide, truncated) = sanitize_preserve(text, wide_chars);
        // Digest context is judged on the bounded full text,
        // not just the wide window: `realm=<secret>` inside
        // the cap is sensitive when the Digest marker sits
        // beyond `cap + 4096` (within the scan bound).
        let (context_text, _) = sanitize_preserve(text, MAX_SCAN_CHARS);
        let ctx = self.ctx(&context_text);
        let (_, spans) = redact_secrets_spans(&wide, &ctx);
        // Position-aware emission: only material whose
        // original offset lies inside the cap is emitted.
        // A replaced span starting inside the cap emits the
        // marker whole; beyond-cap material can never be
        // pulled in by redaction shrinkage.
        let cap_byte = wide
            .char_indices()
            .nth(cap)
            .map(|(b, _)| b)
            .unwrap_or(wide.len());
        let mut out = String::new();
        let mut copied = 0usize;
        for &(start, end) in &spans {
            if start >= cap_byte {
                break;
            }
            out.push_str(&wide[copied..start.min(cap_byte)]);
            out.push_str(REDACTED);
            copied = end;
            if copied >= cap_byte {
                break;
            }
        }
        if copied < cap_byte {
            out.push_str(&wide[copied..cap_byte]);
        }
        if truncated || wide.chars().count() > cap {
            out.push('\u{2026}');
        }
        cap_chars(&out, cap)
    }

    /// True when `text` contains a secret shape, including a
    /// planted marker in credential position shielding a
    /// following/glued/structured tail. A bare `[redacted]`
    /// with nothing behind it is not a secret.
    pub fn contains_secret(&self, text: &str) -> bool {
        let (clean, truncated) = sanitize_preserve(text, MAX_SCAN_CHARS);
        if truncated {
            // Fail closed: the tail past the scan bound was
            // never judged, so a display gate on the original
            // text must not pass it.
            return true;
        }
        if redact_secrets(&clean, &self.ctx(&clean)) != clean {
            return true;
        }
        marker_shields_secret(&clean)
    }

    /// True when `text` is already a safe label: single-line,
    /// no hostile format characters, no secret shape, and no
    /// marker in credential position.
    pub fn is_clean_label(&self, text: &str) -> bool {
        // Bounded like the capped variant: a hostile
        // megabyte label fails closed past the scan bound
        // instead of being walked in full for combining
        // marks. The length check counts at most
        // `MAX_SCAN_CHARS + 1` characters and short-circuits
        // the scans behind it.
        !text.is_empty()
            && text.chars().take(MAX_SCAN_CHARS + 1).count() <= MAX_SCAN_CHARS
            && !text.chars().take(MAX_SCAN_CHARS).any(is_combining_mark)
            && sanitize_display_text(text, MAX_SCAN_CHARS) == text
            && !self.contains_secret(text)
    }

    /// As [`Redactor::is_clean_label`], plus a length cap.
    /// The length check counts at most `max_chars + 1`
    /// characters, so a hostile megabyte label is rejected
    /// without being walked in full.
    pub fn is_clean_label_capped(&self, text: &str, max_chars: usize) -> bool {
        // Length first, counting at most `max_chars + 1`
        // characters (bounded by the scan bound): a hostile
        // megabyte label is rejected without sanitising or
        // secret-scanning it in full.
        let bound = max_chars.min(MAX_SCAN_CHARS);
        text.chars().take(bound.saturating_add(1)).count() <= max_chars
            && !text.chars().take(bound).any(is_combining_mark)
            && sanitize_display_text(text, max_chars) == text
            && !self.contains_secret(text)
    }
}

/// Redact secret shapes with the built-in key set.
/// See [`Redactor::redact`].
pub fn redact(text: &str) -> String {
    Redactor::new().redact(text)
}

/// Redact then cap at `cap` characters.
/// See [`Redactor::redact_capped`].
pub fn redact_capped(text: &str, cap: usize) -> String {
    Redactor::new().redact_capped(text, cap)
}

/// True when `text` contains a secret shape.
/// See [`Redactor::contains_secret`].
pub fn contains_secret(text: &str) -> bool {
    Redactor::new().contains_secret(text)
}

/// True when `text` is already a safe label.
/// See [`Redactor::is_clean_label`].
pub fn is_clean_label(text: &str) -> bool {
    Redactor::new().is_clean_label(text)
}

/// Digest context: a Digest scheme or an unconditional
/// Digest parameter anywhere in the text makes the
/// context-only parameters (`realm`, `uri`, `qop`, …)
/// sensitive for the whole text.
fn has_digest_context(text: &str) -> bool {
    // Bounded: context is judged on at most MAX_SCAN_CHARS.
    let bounded: String = text.chars().take(MAX_SCAN_CHARS).collect();
    let norm = norm_stream(&bounded);
    // Word-based, not substring: `digestive` does not trigger
    // Digest context, while `www_authenticate`,
    // `www authenticate` and `authentication-info` do.
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    for n in &norm {
        if n.ch.is_alphanumeric() {
            if word.len() < 32 {
                word.push(n.ch);
            }
        } else if !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    if words.iter().any(|w| {
        matches!(
            w.as_str(),
            "digest" | "nonce" | "cnonce" | "nextnonce" | "rspauth" | "opaque"
        )
    }) {
        return true;
    }
    words.windows(2).any(|pair| {
        matches!(
            (pair[0].as_str(), pair[1].as_str()),
            ("www", "authenticate") | ("proxy", "authenticate") | ("authentication", "info")
        )
    })
}

/// A planted marker shielding a secret: marker glued to a
/// suffix, or followed by a structured/secret-shaped tail
/// (`[redacted]/tail`, `[redacted] hunter2` in credential
/// position is caught by the engine; this covers the bare
/// forms `contains_secret` must not miss).
fn marker_shields_secret(text: &str) -> bool {
    let norm = norm_stream(text);
    let mut i = 0usize;
    while i < norm.len() {
        if let Some(marker_len) = placeholder_at(&norm, i) {
            let after = i + marker_len;
            if marker_tail_is_secret(&norm, i, after) {
                return true;
            }
            i = after;
        } else {
            i += 1;
        }
    }
    false
}

/// Placeholder spellings a planted marker may take. The
/// normalised view is case-folded, so `[REDACTED]` matches.
const PLACEHOLDERS: &[&str] = &[
    "([redacted])",
    "[[redacted]]",
    "{[redacted]}",
    "[redacted]",
    "<redacted>",
    "[hidden]",
    "(redacted)",
    "{redacted}",
    "[masked]",
    "redacted",
    "masked",
    "hidden",
    "***",
    "**",
    "xxx",
];

/// Length of the placeholder at normalised index `i`, if
/// any. Bare-word placeholders (`hidden`, `masked`) only
/// count at a word boundary on both sides.
fn is_marker_glyph(ch: char) -> bool {
    // Marker material category: symbol glyphs that are
    // neither wrappers (brackets/quotes/angle) nor
    // structural separators (`= : ; , | / \ & ? @`).
    // Whatever remains — ASCII `- # . _ + ~ * ! $ % ^`
    // and every non-ASCII symbol — can spell a planted
    // marker; a finite glyph list leaks its next glyph.
    !ch.is_alphanumeric()
        && !matches!(
            ch,
            ' ' | '\n'
                | '['
                | ']'
                | '{'
                | '}'
                | '('
                | ')'
                | '<'
                | '>'
                | '"'
                | '\''
                | '`'
                | '='
                | ':'
                | ';'
                | ','
                | '|'
                | '/'
                | '\\'
                | '&'
                | '?'
                | '@'
        )
}

/// Symbol-wrapper opener category for bare entry:
/// mirrored bracket glyphs (`⟦⟧`, `⟨⟩`, `【】`,
/// `❨❩`, `﹝﹞`, `⸂⸃`) spell a markup wrapper
/// around their content, where quote/prose glyphs
/// (`«results» sample`, `★menu today`,
/// `— Linux · readiness`) are the documented
/// prose/badge class: they judge the same material
/// in wrapper position (`«code hunterletters»
/// required` arms like its bracket twin), but a
/// single ordinary word with an ordinary tail is
/// quoted prose, not markup. Ranges cover the
/// mirrored-bracket blocks whole, so the next
/// glyph in a block judges like its neighbours
/// instead of leaking past a finite list.
fn is_symbol_wrapper_glyph(ch: char) -> bool {
    // Bracket/quote blocks whole, not glyph by
    // glyph: dingbat quotes, superscript/subscript
    // parens, editorial marks, presentation-form
    // brackets, technical bracket pieces and
    // mirrored brackets are one markup category.
    matches!(
        ch,
        '\u{2045}'..='\u{2046}'
            | '\u{207d}'..='\u{207e}'
            | '\u{208d}'..='\u{208e}'
            | '\u{2308}'..='\u{230b}'
            | '\u{231c}'..='\u{2323}'
            | '\u{2329}'..='\u{232a}'
            | '\u{239b}'..='\u{23b3}'
            | '\u{23dc}'..='\u{23e1}'
            | '\u{275b}'..='\u{2760}'
            | '\u{2768}'..='\u{2775}'
            | '\u{27c5}'..='\u{27ef}'
            | '\u{2983}'..='\u{2998}'
            | '\u{29d8}'..='\u{29db}'
            | '\u{29fc}'..='\u{29fd}'
            | '\u{2e00}'..='\u{2e7f}'
            | '\u{3008}'..='\u{3011}'
            | '\u{3014}'..='\u{301b}'
            | '\u{fd3e}'..='\u{fd3f}'
            | '\u{fe41}'..='\u{fe4f}'
            | '\u{fe59}'..='\u{fe66}'
            | '\u{ff5f}'..='\u{ff60}'
            | '\u{ff62}'..='\u{ff63}'
    )
}

/// Wrapper glyph category: any punctuation/symbol
/// glyph can spell a wrapper around credential
/// material — quote (`«…»`, `“…”`, `'…'`),
/// structural (`|…|`, `/…/`, `\…\`, `` `…` ``),
/// bracket and symbol classes alike. Judging only
/// an enumerated wrapper list leaks the same
/// material one glyph class over, so bare entry
/// and the closer scan use this category whole;
/// position (boundary, glued/spaced opener) and
/// the content/tail judgement keep ordinary prose
/// standing, not a glyph carveout.
fn is_wrapper_glyph(ch: char) -> bool {
    !ch.is_alphanumeric() && !matches!(ch, ' ' | '\n')
}

/// Quote/structural wrapper glyph category:
/// spaced content after one of these
/// (`« code hunterletters »`,
/// `| code hunterletters |`) is a wrapper
/// spelling on its own. Every other glyph
/// category also judges spaced content
/// (`★ code hunterletters ★ required`,
/// `$ code hunterletters $ required`,
/// `) code hunterletters ) required`), but a
/// spaced sentence/badge/dash glyph needs the
/// paired closer or credential evidence in the
/// content before it arms, so spaced prose
/// (`Hello . World`, `★ menu today`,
/// `— Linux · readiness`) stands. Ranges cover
/// the quote/bracket blocks whole.
fn is_spaced_wrapper_glyph(ch: char) -> bool {
    matches!(
        ch,
        '"' | '\''
            | '`'
            | '|'
            | '/'
            | '\\'
            | '*'
            | '_'
            | '\u{00ab}'
            | '\u{00bb}'
            | '\u{2018}'..='\u{201f}'
            | '\u{2039}'..='\u{203a}'
            | '\u{301d}'..='\u{301f}'
    ) || is_symbol_wrapper_glyph(ch)
}

/// Closer glyph for a wrapper opened by `opener`:
/// any wrapper glyph after the content word,
/// whatever class spells it — quote, bracket,
/// structural, symbol, badge, dash, currency,
/// math and emoji closers judge like same-glyph
/// ones (`«code hunterletters★ required`,
/// `"code hunterletters— required`), except
/// joiner punctuation inside the content
/// (`. , ; : =` join name material, as in
/// bracket names) and ASCII quote glyphs inside
/// a differently-quoted wrapper (`"don't"`,
/// `"hello'world"`), which are content material
/// unless they are the opener's own glyph. A
/// finite closer list leaks the same material
/// one glyph class over.
fn is_wrapper_closer(opener: char, ch: char) -> bool {
    ch == opener
        || (is_wrapper_glyph(ch)
            && !matches!(ch, '.' | ',' | ';' | ':' | '=')
            && !matches!(ch, '"' | '\'' | '`'))
}

/// A closer that unambiguously closes the
/// wrapper: the opener's own glyph or a
/// quote/bracket/structural glyph. Other
/// symbol/badge/dash/marker glyphs inside
/// content (`«hello★world» sample`,
/// `*hunter-letters* required`) may be joiner
/// material, so a prose verdict at one does not
/// end the judgement — the scan continues to a
/// strong closer, and credential evidence with
/// no strong closer fails closed whole.
fn is_strong_wrapper_closer(opener: char, ch: char) -> bool {
    ch == opener || is_spaced_wrapper_glyph(ch)
}

fn placeholder_at(norm: &[Norm], i: usize) -> Option<usize> {
    // Marker category, not a glyph list: a run of marker
    // material (`---`, `###`, `...`, `___`, `+++`, `~~~`,
    // `•••`, single `•`, mixed `•○•`) is a planted marker
    // whatever glyphs spell it. The run alone is not
    // secret; only a shielding tail arms, so benign
    // `--config`, `### heading` and `••• report` stand
    // via the tail judgement. A single ASCII glyph is
    // joiner/sentence material (`password-rotation`), so
    // an all-ASCII run needs multiplicity; a run carrying
    // a non-ASCII symbol arms at any length. The scan is
    // capped so a marker flood stays linear; the tail
    // walk consumes the rest of the run as delimiters.
    // Position is part of the category: a symbol run
    // glued to label material or an assignment separator
    // (`★ab=menu`, `🔑=menu`, `--config`) is label/badge
    // material, not a marker — a marker run is delimited
    // (space, structured delimiter, or end of text).
    if norm.get(i).map(|n| is_marker_glyph(n.ch)).unwrap_or(false) {
        let mut end = i;
        let mut non_ascii = false;
        while end < norm.len() && end - i < 64 && is_marker_glyph(norm[end].ch) {
            non_ascii |= !norm[end].ch.is_ascii();
            end += 1;
        }
        let delimited = end >= norm.len()
            || norm[end].ch == ' '
            || (is_marker_tail_delimiter(norm[end].ch) && !matches!(norm[end].ch, '=' | ':'));
        if delimited && (non_ascii || end - i >= 2) {
            return Some(end - i);
        }
    }
    PLACEHOLDERS
        .iter()
        .filter(|marker| starts_with_norm(norm, i, marker))
        .filter(|marker| {
            let bare_word = marker.chars().all(|c| c.is_alphanumeric());
            !bare_word
                || ((i == 0 || !norm[i - 1].ch.is_alphanumeric())
                    && norm
                        .get(i + marker.len())
                        .map(|n| !n.ch.is_alphanumeric())
                        .unwrap_or(true))
        })
        .map(|marker| marker.len())
        .max()
}

/// Delimiters a planted marker may hide behind before its
/// tail: structured joins, wrappers, quotes, symbol joins
/// (`[redacted]~SECRET`, `[redacted]$SECRET`) and newlines
/// (`[redacted]\nSECRET`). One shared set for every marker
/// walk (bare, unquoted-value and quoted-value) so the
/// walks cannot drift apart — each drift was a laundering
/// leak. Benign prose behind these delimiters still
/// survives: the tail must be credential-shaped (or, in
/// credential position on the same line, secret-ish).
fn is_marker_tail_delimiter(ch: char) -> bool {
    matches!(
        ch,
        '/' | ':'
            | '='
            | ','
            | ';'
            | '|'
            | '#'
            | '+'
            | '&'
            | '?'
            | '\\'
            | '.'
            | '-'
            | '_'
            | '('
            | '['
            | '{'
            | '<'
            | ')'
            | ']'
            | '}'
            | '>'
            | '"'
            | '\''
            | '`'
            | '~'
            | '@'
            | '%'
            | '!'
            | '*'
            | '$'
            | '^'
            | '\n'
    )
}

/// Does a credential-shaped tail follow a placeholder at
/// `after` — glued, structured (`[redacted]/tail`,
/// `token=[redacted],tail`) or spaced (`[redacted] tail`)?
/// Benign prose (`[redacted] entry`, `[redacted] report`)
/// is not a tail: the following token must be
/// credential-shaped (digit+letter, symbol-bearing, or
/// long), not merely a word.
fn marker_tail_is_secret(norm: &[Norm], marker_start: usize, after: usize) -> bool {
    if after >= norm.len() {
        return false;
    }
    // A symbol-run marker is punctuation material, not an
    // explicit redaction word: a digit-only follower is a
    // count (`… 99936 more`, `— 42 items`), not a PIN
    // tail. Word/bracket markers (`[redacted] 123456`)
    // keep the digit-tail arm, and credential position
    // (`sid:--- 123456`) is judged in `parse_key_value`.
    let mut symbol_only = norm
        .get(marker_start)
        .map(|n| is_marker_glyph(n.ch))
        .unwrap_or(false);
    let digit_only_tail = |pos: usize| {
        let mut end = pos;
        while end < norm.len() && norm[end].ch.is_ascii_digit() {
            end += 1;
        }
        end > pos
            && norm
                .get(end)
                .map(|n| !n.ch.is_alphanumeric())
                .unwrap_or(true)
    };
    // Glued suffix.
    if norm[after].ch.is_alphanumeric() {
        return !(symbol_only && digit_only_tail(after)) && credential_shaped_token(norm, after);
    }
    let mut pos = after;
    // Bound the marker run: re-running an unbounded tail
    // walk from every marker in a `[redacted]` flood is
    // quadratic. Past the cap the tail is judged secret
    // (fail closed), which also makes the first marker
    // consume the run in one pass.
    let mut markers = 0usize;
    // Wrapper closers / quotes around the marker, then
    // structured delimiters, then spaces: `([redacted]) x`,
    // `[redacted] "x"`, structured `,x` tails alike.
    // Dot/hyphen/underscore joins and open brackets are
    // delimiters too: `[redacted].SECRET`,
    // `token=[redacted]-SECRET`, `[redacted](SECRET)`.
    loop {
        let mut advanced = false;
        while pos < norm.len() && is_marker_tail_delimiter(norm[pos].ch) {
            pos += 1;
            advanced = true;
        }
        let spaced = skip_spaces(norm, pos);
        if spaced > pos {
            pos = spaced;
            advanced = true;
        }
        // A second planted marker does not end the tail:
        // `[redacted] [redacted] SECRET`.
        if let Some(marker_len) = placeholder_at(norm, pos) {
            markers += 1;
            if markers > 16 {
                return true;
            }
            symbol_only &= is_marker_glyph(norm[pos].ch);
            pos += marker_len;

            if pos < norm.len() && norm[pos].ch.is_alphanumeric() {
                return !(symbol_only && digit_only_tail(pos))
                    && credential_shaped_token(norm, pos);
            }
            continue;
        }
        if !advanced {
            break;
        }
        if pos < norm.len() && norm[pos].ch.is_alphanumeric() {
            break;
        }
    }
    if pos >= norm.len() || !norm[pos].ch.is_alphanumeric() {
        return false;
    }
    if let Some((_, _, word)) = peek_word(norm, pos) {
        if is_stopword(&word) || is_stopword_digit_word(&word) {
            return false;
        }
    }
    !(symbol_only && digit_only_tail(pos)) && credential_shaped_token(norm, pos)
}

/// End of a shielding marker tail: walk the whole
/// marker/delimiter/space run, then the tail token to its
/// delimiter. Stopping at the first `]` instead pairs
/// markers up (`[redacted] [redacted] ...` consumed two at
/// a time) and can strand the real tail behind a leftover
/// `]` with no marker left to judge it, so a bare marker
/// flood leaked its tail even with the tail scan bounded.
/// The walk is linear: scanning resumes at the returned
/// end.
fn marker_tail_end(norm: &[Norm], after: usize) -> usize {
    let mut pos = after;
    loop {
        let mut advanced = false;
        while pos < norm.len() && is_marker_tail_delimiter(norm[pos].ch) {
            pos += 1;
            advanced = true;
        }
        let spaced = skip_spaces(norm, pos);
        if spaced > pos {
            pos = spaced;
            advanced = true;
        }
        if let Some(marker_len) = placeholder_at(norm, pos) {
            pos += marker_len;
            continue;
        }
        if !advanced {
            break;
        }
        if pos < norm.len() && norm[pos].ch.is_alphanumeric() {
            break;
        }
    }
    let mut end = pos;
    while end < norm.len()
        && !matches!(
            norm[end].ch,
            '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|'
        )
    {
        end += 1;
    }
    end.max(after)
}

/// Prose word with a numeric suffix (`entry123456`,
/// `reset123`): a numbered label, not a credential tail.
fn is_stopword_digit_word(word: &str) -> bool {
    let stem = word.trim_end_matches(|c: char| c.is_ascii_digit());
    stem.len() < word.len() && stem.len() >= 3 && is_stopword(stem)
}

/// Credential-shaped token at `pos`: digit+letter, a symbol
/// inside the token, or a long opaque run.
fn credential_shaped_token(norm: &[Norm], pos: usize) -> bool {
    let mut end = pos;
    while end < norm.len()
        && end - pos < 256
        && !matches!(
            norm[end].ch,
            ' ' | '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
        )
    {
        end += 1;
    }
    let token = &norm[pos..end];
    let has_digit = token.iter().any(|n| n.ch.is_ascii_digit());
    let has_letter = token.iter().any(|n| n.ch.is_ascii_alphabetic());
    let has_symbol = token.iter().any(|n| !n.ch.is_alphanumeric());
    (has_digit && has_letter && token.len() >= 6)
        || (has_symbol && token.len() >= 8)
        || token.len() >= 16
        // Digit-only tails (PIN-shaped) behind a marker or
        // in a credential list are still credential tails.
        || (has_digit && !has_letter && !has_symbol && token.len() >= 6)
}

/// Preserve text (including hostile format glyphs, so
/// benign badge spellings round-trip exact and consumer
/// supplements can escape them) while capping the scan
/// at `max_chars` characters. Judgement is position-
/// aware in the normalised view: hostile format glued
/// inside a word joins a split key, at a word boundary
/// it is wrapper material. Returns the text and whether
/// it was truncated.
fn sanitize_preserve(text: &str, max_chars: usize) -> (String, bool) {
    let mut out = String::with_capacity(text.len().min(4_096));
    let mut chars = 0usize;
    // Bound the total scan, not only kept chars: a hostile
    // -format flood of any size must not be walked in full.
    let scan_bound = max_chars.saturating_add(8_192);
    for (scanned, c) in text.chars().enumerate() {
        if chars >= max_chars || scanned >= scan_bound {
            return (out, true);
        }
        out.push(c);
        chars += 1;
    }
    (out, false)
}

/// Invisible/spoofing format characters that must not split
/// a key or label. One shared definition for both
/// sanitisers: divergence between them is exactly the bug
/// class this crate exists to kill (a key split by U+2061 /
/// U+2800 / U+0600 joined in the display pipeline but
/// leaked through `redact()`).
fn is_hostile_format(c: char) -> bool {
    (c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
        || matches!(
            c,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}' | '\u{200F}' | '\u{061C}'
                | '\u{200B}'..='\u{200D}'
                | '\u{FEFF}'
                | '\u{2060}' | '\u{00AD}' | '\u{034F}' | '\u{180B}'..='\u{180F}'
                | '\u{1D17B}'..='\u{1D182}' | '\u{13430}'..='\u{13442}'
                | '\u{17B4}' | '\u{17B5}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{E0100}'..='\u{E01EF}'
                | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}'
                | '\u{FFF0}'..='\u{FFF8}'
                | '\u{E0000}'..='\u{E00FF}'
                | '\u{FFFC}' | '\u{115F}' | '\u{1160}'
                | '\u{3164}' | '\u{FFA0}'
                | '\u{2061}'..='\u{2065}' | '\u{206A}'..='\u{206F}'
                | '\u{2800}' | '\u{FFF9}'..='\u{FFFB}'
                | '\u{0600}'..='\u{0605}' | '\u{06DD}' | '\u{070F}'
                | '\u{0890}'..='\u{0891}' | '\u{08E2}'
                | '\u{110BD}' | '\u{110CD}'
                | '\u{FDD0}'..='\u{FDEF}' | '\u{FFFE}' | '\u{FFFF}'
                | '\u{E000}'..='\u{F8FF}'
                | '\u{F0000}'..='\u{FFFFD}'
                | '\u{100000}'..='\u{10FFFD}'
        )
        // Supplementary-plane noncharacters xFFFE/xFFFF.
        || ((c as u32) & 0xFFFE == 0xFFFE && (c as u32) > 0xFFFF)
}

/// Combining marks: stripped for matching (a combining mark
/// inside a key must not split it) and rejected by the
/// clean-label gate, but preserved in display text and
/// untouched `redact()` output (decomposed names are
/// legitimate display text; they are not clean labels).
fn is_combining_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Cap at `cap` characters, replacing the last kept
/// character with an ellipsis when truncated.
fn cap_chars(text: &str, cap: usize) -> String {
    if text.chars().take(cap.saturating_add(1)).count() <= cap {
        return text.to_string();
    }
    let mut out: String = text.chars().take(cap.saturating_sub(1)).collect();
    if cap > 0 {
        out.push('\u{2026}');
    }
    out
}

/// Strip control characters, bidi overrides/isolates and
/// zero-width characters, collapse whitespace runs to one
/// space, and cap the result at `max_chars` characters
/// (with an ellipsis when truncated). Pure and total.
pub fn sanitize_display_text(text: &str, max_chars: usize) -> String {
    sanitize_display_text_flagged(text, max_chars).0
}

/// As `sanitize_display_text`, plus whether the result was
/// truncated (cap or scan bound) — the redaction pipeline
/// needs this for its wide-boundary guard.
fn sanitize_display_text_flagged(text: &str, max_chars: usize) -> (String, bool) {
    let mut out = String::new();
    let mut truncated = false;
    let mut chars = 0usize;
    let mut pending_space = false;
    for c in text.chars().take(MAX_SANITIZE_SCAN_CHARS) {
        let hostile = is_hostile_format(c);
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if hostile {
            continue;
        }
        if pending_space {
            if chars >= max_chars {
                // Truncation through a space is still
                // truncation (proof23): mark it.
                if max_chars > 0 {
                    out.pop();
                    out.push('\u{2026}');
                }
                truncated = true;
                break;
            }
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars >= max_chars {
            if max_chars > 0 {
                out.pop();
                out.push('…');
            }
            return (out, true);
        }
        out.push(c);
        chars += 1;
    }
    // Scan-cap truncation is truncation (lock4): input past
    // the scan bound was never examined, so mark it rather
    // than presenting a prefix as the whole label.
    if text.chars().nth(MAX_SANITIZE_SCAN_CHARS).is_some() && max_chars > 0 {
        if chars >= max_chars {
            out.pop();
        }
        out.push('\u{2026}');
        truncated = true;
    }
    (out, truncated)
}

// ---------- secret-shape redaction (redact before cap) ----------
//
// The engine below is harvested from the strongest
// per-crate copy (crabby-lock's unified shell redactor,
// itself the merge of the login agent/shell engines) and
// extended with the services/firewall/recovery/diskmgr
// semantics in the corpus: entity/escape decoding,
// separator-joined and buried separators, glued keys,
// Digest parameter context and consumer extra keys.
//
// Matching runs on a normalised view (fullwidth/math/
// circled/homoglyph letters folded, percent-escapes decoded
// — repeatedly, so `%253D` is `=` — case folded) while
// replacement spans map back to the original bytes, so
// untouched text is preserved exactly. Keys may be spaced
// (`p a s s w o r d`, `api key`, `pass word`), quoted/JSON
// (`"password": "…"`), or compound (`db_password`,
// `x-api-key`); values may be quoted, and password/header/
// digest values are consumed to their delimiter so a spaced
// passphrase does not leak its tail. Work is bounded: the
// scan is at most MAX_SCAN_CHARS and every match attempt
// has bounded lookahead, so hostile text cannot make this
// quadratic.

pub const REDACTED: &str = "[redacted]";

/// One normalised character plus its byte span in the
/// original text.
#[derive(Clone, Copy)]
struct Norm {
    ch: char,
    start: usize,
    end: usize,
}

/// Fold a character for secret-shape matching: fullwidth,
/// mathematical and circled alphanumerics and the common
/// Cyrillic/Greek homoglyphs become their ASCII twins, and
/// case is folded. Output text is never taken from this
/// view, only match decisions.
pub fn fold_char(c: char) -> char {
    let c = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        // Unicode spaces fold to a plain separator so a key
        // split by NBSP / en-space / narrow NBSP still joins.
        '\u{00a0}'
        | '\u{1680}'
        | '\u{2000}'..='\u{200a}'
        | '\u{202f}'
        | '\u{205f}'
        | '\u{3000}' => ' ',
        // Line/paragraph separators are newlines, matching
        // the display pipeline (which collapses them).
        '\u{2028}' | '\u{2029}' => '\n',
        // Latin Extended Additional / Extended-B vowels
        // with tone marks (`pấssword:`).
        '\u{1ea0}'..='\u{1eb7}' | '\u{0200}'..='\u{0203}' => 'a',
        '\u{1eb8}'..='\u{1ec7}' | '\u{0204}'..='\u{0207}' => 'e',
        '\u{1ec8}'..='\u{1ecb}' | '\u{0208}'..='\u{020b}' => 'i',
        '\u{1ecc}'..='\u{1ee3}' | '\u{020c}'..='\u{020f}' | '\u{01a0}' | '\u{01a1}' => 'o',
        '\u{1ee4}'..='\u{1ef1}' | '\u{0214}'..='\u{0217}' | '\u{01af}' | '\u{01b0}' => 'u',
        '\u{1ef2}'..='\u{1ef9}' => 'y',
        '\u{0218}' | '\u{0219}' | '\u{1e60}'..='\u{1e63}' => 's',
        '\u{021a}' | '\u{021b}' | '\u{1e6a}'..='\u{1e71}' => 't',
        '\u{1e04}'..='\u{1e07}' => 'b',
        '\u{1e0a}'..='\u{1e13}' => 'd',
        '\u{1e30}'..='\u{1e35}' => 'k',
        '\u{1e36}'..='\u{1e3b}' => 'l',
        '\u{1e3e}'..='\u{1e43}' => 'm',
        '\u{1e44}'..='\u{1e4b}' => 'n',
        '\u{1e54}'..='\u{1e59}' => 'p',
        '\u{1e5a}'..='\u{1e5f}' | '\u{0210}'..='\u{0213}' => 'r',
        // Circled and superscript digits.
        '\u{24ea}' => '0',
        '\u{2460}'..='\u{2468}' => char::from_u32('1' as u32 + (c as u32 - 0x2460)).unwrap_or(c),
        '\u{2070}' => '0',
        '\u{00b9}' => '1',
        '\u{00b2}' => '2',
        '\u{00b3}' => '3',
        '\u{2074}'..='\u{2079}' => char::from_u32('4' as u32 + (c as u32 - 0x2074)).unwrap_or(c),
        // Diacritic folding for Latin-1 / Latin Extended-A
        // letters, so `pässword:` matches `password`.
        'à'..='å' | 'À'..='Å' | 'ā' | 'ă' | 'ą' | 'ǎ' => 'a',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' | 'Ç' => 'c',
        'ď' | 'đ' | 'ð' | 'Ð' => 'd',
        'è'..='ë' | 'È'..='Ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => 'g',
        'ĥ' | 'ħ' => 'h',
        'ì'..='ï' | 'Ì'..='Ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
        'ĵ' => 'j',
        'ķ' => 'k',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => 'l',
        'ñ' | 'ń' | 'ņ' | 'ň' | 'Ñ' => 'n',
        'ò'..='ö' | 'ø' | 'Ò'..='Ö' | 'Ø' | 'ō' | 'ŏ' | 'ő' | 'ǒ' => 'o',
        'ŕ' | 'ŗ' | 'ř' => 'r',
        'ś' | 'ŝ' | 'ş' | 'š' | 'ß' => 's',
        'ţ' | 'ť' | 'ŧ' => 't',
        'ù'..='ü' | 'Ù'..='Ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ǔ' => 'u',
        'ý' | 'ÿ' | 'Ý' | 'ŷ' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        'æ' | 'Æ' => 'a',
        'œ' | 'Œ' => 'o',
        // Mathematical alphanumeric Latin ranges only; the
        // Greek math block (U+1D6A8+) is not modulo-mapped
        // onto Latin letters.
        '\u{1d400}'..='\u{1d6a5}' => {
            let i = (c as u32 - 0x1d400) % 52;
            if i < 26 {
                char::from_u32('A' as u32 + i).unwrap_or(c)
            } else {
                char::from_u32('a' as u32 + i - 26).unwrap_or(c)
            }
        }
        '\u{1d7ce}'..='\u{1d7ff}' => {
            char::from_u32('0' as u32 + (c as u32 - 0x1d7ce) % 10).unwrap_or(c)
        }
        '\u{24b6}'..='\u{24cf}' => char::from_u32('A' as u32 + (c as u32 - 0x24b6)).unwrap_or(c),
        '\u{24d0}'..='\u{24e9}' => char::from_u32('a' as u32 + (c as u32 - 0x24d0)).unwrap_or(c),
        'а' | 'А' | 'α' | 'Α' => 'a',
        'е' | 'Е' | 'ε' | 'Ε' => 'e',
        'о' | 'О' | 'ο' | 'Ο' => 'o',
        'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
        'с' | 'С' => 'c',
        'у' | 'У' => 'y',
        'х' | 'Х' | 'χ' | 'Χ' => 'x',
        'і' | 'І' | 'ι' | 'Ι' => 'i',
        'ѕ' | 'Ѕ' | 'ς' | 'σ' => 's',
        'к' | 'К' | 'κ' | 'Κ' => 'k',
        'м' | 'М' => 'm',
        'н' | 'Н' => 'h',
        'т' | 'Т' | 'τ' | 'Τ' => 't',
        'в' | 'В' => 'b',
        'ν' | 'Ν' => 'v',
        'υ' | 'Υ' => 'u',
        'ω' | 'Ω' => 'w',
        '\u{201c}' | '\u{201d}' | '\u{201e}' => '"',
        '\u{2018}' | '\u{2019}' | '\u{201a}' => '\'',
        // Modifier letters that look like apostrophes are
        // alphanumeric, so without folding they break the
        // separator walk instead of joining it.
        '\u{02b9}' | '\u{02bb}' | '\u{02bc}' | '\u{02bd}' => '\'',
        '\u{02c6}' => '^',
        '\u{02dc}' => '~',
        _ => c,
    };
    c.to_lowercase().next().unwrap_or(c)
}

/// Normalised-view fold: modifier letters are
/// alphanumeric, so without folding a modifier
/// quote mark (`ʺcode hunterlettersʺ`, `ˋ…ˋ`,
/// `ˇ…ˇ`, `ꞌ…ꞌ`) breaks the separator walk
/// instead of spelling a quote wrapper. The
/// modifier blocks fold whole to the quote
/// category in the normalised view only — the
/// public `fold_char` keeps spacing modifier
/// letters (`ː`, `˸`) in their separator class
/// for consumer supplements, whose judgement
/// folding them to an ASCII quote would erase.
fn norm_fold_char(c: char) -> char {
    match c {
        '\u{02c6}' => '^',
        '\u{02dc}' => '~',
        '\u{02b0}'..='\u{02ff}' | '\u{a700}'..='\u{a71f}' | '\u{a78c}' => '\'',
        _ => fold_char(c),
    }
}

/// Alphanumeric-class wrapper glyph category:
/// enclosed/squared letters (So), other-number and
/// letter-number glyphs (No/Nl: circled, parenthesised
/// and full-stop digits, fractions, Roman numerals),
/// modifier letters (Lm), spacing/enclosing/
/// nonspacing marks (Mc/Me/Mn), blank filler
/// letters and unassigned glyphs in alphabetic-
/// reserved ranges (category Cn, but Alphabetic to
/// Rust, so `char::is_alphanumeric` holds) are
/// alphanumeric, so an alphanumeric exclusion in
/// wrapper judgement leaks the same credential
/// material one glyph class over
/// (`Ⓐcode hunterlettersⒶ required`,
/// `①code hunterletters① required`,
/// `ᴬcode hunterlettersᴬ required`, enclosing-mark,
/// vowel-sign, blank-filler and reserved-glyph
/// spellings) while symbol twins arm. Ranges cover
/// those categories whole, merged across gaps
/// carrying no ordinary letter/digit, so the next
/// glyph in a category judges like its neighbours
/// instead of leaking past a finite list. Ordinary
/// assigned letters/digits are word/count material,
/// not wrapper glyphs.
fn is_alphanumeric_wrapper_glyph(c: char) -> bool {
    c > '\u{b1}'
        && matches!(
            c,
            | '\u{b2}'..='\u{b3}' | '\u{b9}' | '\u{bc}'..='\u{be}' | '\u{2b0}'..='\u{36f}' | '\u{374}' | '\u{37a}'
            | '\u{488}'..='\u{489}' | '\u{559}' | '\u{5b0}'..='\u{5c7}' | '\u{610}'..='\u{61a}' | '\u{640}' | '\u{64b}'..='\u{65f}'
            | '\u{670}' | '\u{6d6}'..='\u{6ed}' | '\u{711}' | '\u{730}'..='\u{73f}' | '\u{7a6}'..='\u{7b0}' | '\u{7f4}'..='\u{7fa}'
            | '\u{816}'..='\u{82c}' | '\u{8c9}'..='\u{903}' | '\u{93a}'..='\u{93b}' | '\u{93e}'..='\u{94f}' | '\u{955}'..='\u{957}' | '\u{962}'..='\u{963}'
            | '\u{971}' | '\u{981}'..='\u{983}' | '\u{9be}'..='\u{9cc}' | '\u{9d7}' | '\u{9e2}'..='\u{9e3}' | '\u{9f4}'..='\u{9f9}'
            | '\u{a01}'..='\u{a03}' | '\u{a3e}'..='\u{a51}' | '\u{a70}'..='\u{a71}' | '\u{a75}'..='\u{a83}' | '\u{abe}'..='\u{acc}' | '\u{ae2}'..='\u{ae3}'
            | '\u{afa}'..='\u{b03}' | '\u{b3e}'..='\u{b57}' | '\u{b62}'..='\u{b63}' | '\u{b72}'..='\u{b82}' | '\u{bbe}'..='\u{bcc}' | '\u{bd7}'
            | '\u{bf0}'..='\u{c04}' | '\u{c3e}'..='\u{c56}' | '\u{c62}'..='\u{c63}' | '\u{c78}'..='\u{c7e}' | '\u{c81}'..='\u{c83}' | '\u{cbe}'..='\u{cd6}'
            | '\u{ce2}'..='\u{ce3}' | '\u{cf3}'..='\u{d03}' | '\u{d3e}'..='\u{d4c}' | '\u{d57}'..='\u{d5e}' | '\u{d62}'..='\u{d63}' | '\u{d70}'..='\u{d78}'
            | '\u{d81}'..='\u{d83}' | '\u{dcf}'..='\u{ddf}' | '\u{df2}'..='\u{df3}' | '\u{e31}' | '\u{e34}'..='\u{e3a}' | '\u{e46}'..='\u{e4d}'
            | '\u{eb1}' | '\u{eb4}'..='\u{ebc}' | '\u{ec6}'..='\u{ecd}' | '\u{f2a}'..='\u{f33}' | '\u{f71}'..='\u{f83}' | '\u{f8d}'..='\u{fbc}'
            | '\u{102b}'..='\u{103e}' | '\u{1056}'..='\u{1059}' | '\u{105e}'..='\u{1060}' | '\u{1062}'..='\u{1064}' | '\u{1067}'..='\u{106d}' | '\u{1071}'..='\u{1074}'
            | '\u{1082}'..='\u{108d}' | '\u{108f}' | '\u{109a}'..='\u{109d}' | '\u{10fc}' | '\u{1369}'..='\u{137c}' | '\u{16ee}'..='\u{16f0}'
            | '\u{1712}'..='\u{1713}' | '\u{1732}'..='\u{1733}' | '\u{1752}'..='\u{1753}' | '\u{1772}'..='\u{1773}' | '\u{17b6}'..='\u{17d7}' | '\u{17f0}'..='\u{17f9}'
            | '\u{1843}' | '\u{1885}'..='\u{1886}' | '\u{18a9}' | '\u{1920}'..='\u{1938}' | '\u{19da}' | '\u{1a17}'..='\u{1a1b}'
            | '\u{1a55}'..='\u{1a74}' | '\u{1aa7}'..='\u{1b04}' | '\u{1b35}'..='\u{1b43}' | '\u{1b80}'..='\u{1b82}' | '\u{1ba1}'..='\u{1bad}' | '\u{1be7}'..='\u{1bf1}'
            | '\u{1c24}'..='\u{1c36}' | '\u{1c78}'..='\u{1c7d}' | '\u{1d2c}'..='\u{1d6a}' | '\u{1d78}' | '\u{1d9b}'..='\u{1dff}' | '\u{2070}'..='\u{20ff}'
            | '\u{2150}'..='\u{2182}' | '\u{2185}'..='\u{2793}' | '\u{2c7c}'..='\u{2c7d}' | '\u{2cfd}' | '\u{2d6f}' | '\u{2de0}'..='\u{3005}'
            | '\u{3007}'..='\u{303b}' | '\u{309d}'..='\u{309e}' | '\u{30fc}'..='\u{30fe}' | '\u{3192}'..='\u{3195}' | '\u{3220}'..='\u{32bf}' | '\u{a015}'
            | '\u{a4f8}'..='\u{a4fd}' | '\u{a60c}' | '\u{a670}'..='\u{a67f}' | '\u{a69c}'..='\u{a69f}' | '\u{a6e6}'..='\u{a71f}' | '\u{a770}'
            | '\u{a788}' | '\u{a7f2}'..='\u{a7f4}' | '\u{a7f8}'..='\u{a7f9}' | '\u{a802}' | '\u{a80b}' | '\u{a823}'..='\u{a835}'
            | '\u{a880}'..='\u{a881}' | '\u{a8b4}'..='\u{a8c5}' | '\u{a8ff}' | '\u{a926}'..='\u{a92a}' | '\u{a947}'..='\u{a952}' | '\u{a980}'..='\u{a983}'
            | '\u{a9b4}'..='\u{a9cf}' | '\u{a9e5}'..='\u{a9e6}' | '\u{aa29}'..='\u{aa36}' | '\u{aa43}' | '\u{aa4c}'..='\u{aa4d}' | '\u{aa70}'
            | '\u{aa7b}'..='\u{aa7d}' | '\u{aab0}' | '\u{aab2}'..='\u{aab4}' | '\u{aab7}'..='\u{aab8}' | '\u{aabe}' | '\u{aadd}'
            | '\u{aaeb}'..='\u{aaef}' | '\u{aaf3}'..='\u{aaf5}' | '\u{ab5c}'..='\u{ab5f}' | '\u{ab69}' | '\u{abe3}'..='\u{abea}' | '\u{fb1e}'
            | '\u{ff70}' | '\u{ff9e}'..='\u{ff9f}' | '\u{10107}'..='\u{1018b}' | '\u{102e1}'..='\u{102fb}' | '\u{10320}'..='\u{10323}' | '\u{10341}'
            | '\u{1034a}' | '\u{10376}'..='\u{1037a}' | '\u{103d1}'..='\u{103d5}' | '\u{10780}'..='\u{107ba}' | '\u{10858}'..='\u{1085f}' | '\u{10879}'..='\u{1087f}'
            | '\u{108a7}'..='\u{108af}' | '\u{108fb}'..='\u{108ff}' | '\u{10916}'..='\u{1091b}' | '\u{109bc}'..='\u{109bd}' | '\u{109c0}'..='\u{109ff}' | '\u{10a01}'..='\u{10a0f}'
            | '\u{10a40}'..='\u{10a48}' | '\u{10a7d}'..='\u{10a7e}' | '\u{10a9d}'..='\u{10a9f}' | '\u{10aeb}'..='\u{10aef}' | '\u{10b58}'..='\u{10b5f}' | '\u{10b78}'..='\u{10b7f}'
            | '\u{10ba9}'..='\u{10baf}' | '\u{10cfa}'..='\u{10cff}' | '\u{10d24}'..='\u{10d27}' | '\u{10e60}'..='\u{10e7e}' | '\u{10eab}'..='\u{10eac}' | '\u{10f1d}'..='\u{10f26}'
            | '\u{10f51}'..='\u{10f54}' | '\u{10fc5}'..='\u{10fcb}' | '\u{11000}'..='\u{11002}' | '\u{11038}'..='\u{11065}' | '\u{11073}'..='\u{11074}' | '\u{11080}'..='\u{11082}'
            | '\u{110b0}'..='\u{110c2}' | '\u{11100}'..='\u{11102}' | '\u{11127}'..='\u{11132}' | '\u{11145}'..='\u{11146}' | '\u{11180}'..='\u{11182}' | '\u{111b3}'..='\u{111bf}'
            | '\u{111ce}'..='\u{111cf}' | '\u{111e1}'..='\u{111f4}' | '\u{1122c}'..='\u{1123e}' | '\u{11241}' | '\u{112df}'..='\u{112e8}' | '\u{11300}'..='\u{11303}'
            | '\u{1133e}'..='\u{1134c}' | '\u{11357}' | '\u{11362}'..='\u{11363}' | '\u{11435}'..='\u{11445}' | '\u{114b0}'..='\u{114c1}' | '\u{115af}'..='\u{115be}'
            | '\u{115dc}'..='\u{115dd}' | '\u{11630}'..='\u{11640}' | '\u{116ab}'..='\u{116b5}' | '\u{1171d}'..='\u{1172a}' | '\u{1173a}'..='\u{1173b}' | '\u{1182c}'..='\u{11838}'
            | '\u{118ea}'..='\u{118f2}' | '\u{11930}'..='\u{1193c}' | '\u{11940}' | '\u{11942}' | '\u{119d1}'..='\u{119df}' | '\u{119e4}'
            | '\u{11a01}'..='\u{11a0a}' | '\u{11a35}'..='\u{11a39}' | '\u{11a3b}'..='\u{11a3e}' | '\u{11a51}'..='\u{11a5b}' | '\u{11a8a}'..='\u{11a97}' | '\u{11c2f}'..='\u{11c3e}'
            | '\u{11c5a}'..='\u{11c6c}' | '\u{11c92}'..='\u{11cb6}' | '\u{11d31}'..='\u{11d43}' | '\u{11d47}' | '\u{11d8a}'..='\u{11d96}' | '\u{11ef3}'..='\u{11f01}'
            | '\u{11f03}' | '\u{11f34}'..='\u{11f40}' | '\u{11fc0}'..='\u{11fd4}' | '\u{12400}'..='\u{1246e}' | '\u{16b40}'..='\u{16b43}' | '\u{16b5b}'..='\u{16b61}'
            | '\u{16e80}'..='\u{16e96}' | '\u{16f4f}' | '\u{16f51}'..='\u{16ff1}' | '\u{1aff0}'..='\u{1affe}' | '\u{1bc9e}'..='\u{1d378}' | '\u{1e000}'..='\u{1e08f}'
            | '\u{1e137}'..='\u{1e13d}' | '\u{1e4eb}' | '\u{1e8c7}'..='\u{1e8cf}' | '\u{1e947}'..='\u{1e94b}' | '\u{1ec71}'..='\u{1ed3d}' | '\u{1f100}'..='\u{1f189}'
            | '\u{fe20}'..='\u{fe2f}'
            // Blank filler letters and alphabetic-
            // reserved (Cn) ranges whole, plus the
            // small assigned runs at their edges.
            | '\u{558}' | '\u{58b}'..='\u{58c}' | '\u{5c8}'..='\u{5c9}' | '\u{88f}' | '\u{897}'
            | '\u{c58}'..='\u{c5a}' | '\u{c5c}' | '\u{cdc}' | '\u{115f}'..='\u{1160}' | '\u{1c89}'..='\u{1c8a}'
            | '\u{3164}' | '\u{a7cb}'..='\u{a7cf}' | '\u{a7d2}' | '\u{a7d4}' | '\u{a7da}'..='\u{a7dd}'
            | '\u{a7e2}' | '\u{a7f1}' | '\u{ab6c}'..='\u{ab6d}' | '\u{ffa0}' | '\u{105c0}'..='\u{105f3}'
            | '\u{107bb}'..='\u{107bf}' | '\u{10940}'..='\u{10959}' | '\u{10d4a}'..='\u{10d65}' | '\u{10d69}'
            | '\u{10d6f}'..='\u{10d85}' | '\u{10ec2}'..='\u{10ec7}' | '\u{10ecb}'..='\u{10ecd}'
            | '\u{10ed9}'..='\u{10eee}' | '\u{10ef3}' | '\u{10ef5}' | '\u{10ef7}'..='\u{10ef8}'
            | '\u{10efa}'..='\u{10efc}' | '\u{11380}'..='\u{11389}' | '\u{1138b}' | '\u{1138e}'
            | '\u{11390}'..='\u{113b5}' | '\u{113b7}'..='\u{113c0}' | '\u{113c2}' | '\u{113c5}'
            | '\u{113c7}'..='\u{113ca}' | '\u{113cc}'..='\u{113cd}' | '\u{113d1}' | '\u{113d3}'
            | '\u{11b0a}' | '\u{11b60}'..='\u{11b67}' | '\u{11bc0}'..='\u{11be0}'
            | '\u{11db0}'..='\u{11ddb}' | '\u{11df0}'..='\u{11df1}' | '\u{1246f}'
            | '\u{12475}'..='\u{1247f}' | '\u{12550}'..='\u{12686}' | '\u{13441}'..='\u{13442}'
            | '\u{13460}'..='\u{143fa}' | '\u{16100}'..='\u{1612e}' | '\u{16d40}'..='\u{16d6c}'
            | '\u{16ea0}'..='\u{16eb8}' | '\u{16ebb}'..='\u{16ed3}' | '\u{16ff2}'..='\u{16ff6}'
            | '\u{187f8}'..='\u{187ff}' | '\u{18cd6}'..='\u{18cda}' | '\u{18cff}'
            | '\u{18d09}'..='\u{18d20}' | '\u{18d80}'..='\u{18df2}' | '\u{18e00}'..='\u{19191}'
            | '\u{191a0}'..='\u{191d2}' | '\u{1b123}'..='\u{1b128}' | '\u{1b150}'..='\u{1b152}'
            | '\u{1b168}' | '\u{1d6a6}' | '\u{1df1f}'..='\u{1df24}' | '\u{1df2b}'..='\u{1df81}'
            | '\u{1df90}'..='\u{1df96}' | '\u{1dfcd}'..='\u{1dfff}' | '\u{1e5d0}'..='\u{1e5ed}'
            | '\u{1e5f0}' | '\u{1e6c0}'..='\u{1e6de}' | '\u{1e6e0}'..='\u{1e6f5}'
            | '\u{1e6fe}'..='\u{1e6ff}' | '\u{2b73a}'..='\u{2b73f}' | '\u{2b81e}'
            | '\u{2cea2}'..='\u{2cead}' | '\u{2ebf0}'..='\u{2ee5d}' | '\u{323b0}'..='\u{33479}'
            | '\u{3d000}'..='\u{3fc3f}'
        )
}

/// Normalised-view fold with position: an
/// alphanumeric-class wrapper glyph at a word
/// boundary (not glued between alphanumeric
/// neighbours) folds to the badge/marker wrapper
/// category, so every wrapper arm — glued, spaced,
/// unclosed, bare, stopword-tail, first-word,
/// leading-joiner, mixed-closer and credential
/// position — judges the same material as its
/// symbol twin, bounded and fail-closed. The same
/// glyph glued inside a word is letter material
/// (`pⒶssword:` keeps its letter fold, Indic vowel
/// signs inside a word stay word material), and
/// mirrored bracket glyphs keep their markup tier.
/// Benign neighbours keep the prose tier judgement:
/// `Ⓐhello worldⒶ sample`, `ⒶⒷⒸ sample`,
/// `① hello world ① sample`, `½ cup sample` and
/// `Ⅰ. Introduction sample` stand; ordinary wrapped
/// words with a stopword tail arm fail-closed as
/// the flagged benign conflict, like every other
/// wrapper spelling.
fn norm_fold_at(c: char, internal: bool) -> char {
    if is_hostile_format(c) {
        // Boundary hostile format is wrapper material;
        // internal hostile format is dropped by the
        // literal path before folding (split-key join).
        return if internal { c } else { '\u{2605}' };
    }
    if c.is_ascii() {
        return norm_fold_char(c);
    }
    if !internal
        && !(is_symbol_wrapper_glyph(c) && !c.is_alphanumeric())
        && !matches!(c, '\u{2b0}'..='\u{2ff}' | '\u{a700}'..='\u{a71f}' | '\u{a78c}')
        && is_alphanumeric_wrapper_glyph(c)
    {
        '\u{2605}'
    } else {
        norm_fold_char(c)
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Is a glyph letter/badge material glued after a
/// word, rather than wrapper material? A glyph at a
/// word start is a wrapper opener
/// (`\u{24b6}code hunterletters\u{24b6} required`);
/// glued inside a word it is letter material
/// (`p\u{24b6}ssword:`); glued after a word it is a
/// badge/exponent (`y:a\u{b2}`, `colleague\u{fe0f}
/// menu`) unless the word before it is structure
/// material (`\u{24b6}field\u{24b6} hunterletters`)
/// or a stopword tail follows it
/// (`hunterletters\u{24b6} required`), where it is
/// the wrapper closer. The preceding word is read
/// from the normalised view, so an opener spelled
/// as an entity/escape or a blank/reserved glyph
/// does not fuse into it and expire the judgement.
fn badge_after_word(prev: &[Norm], glued_alnum: bool, following_word: &str) -> bool {
    let prev_word: String = prev
        .iter()
        .rev()
        .take_while(|n| n.ch.is_alphanumeric())
        .take(24)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|n| fold_char(n.ch).to_ascii_lowercase())
        .collect();
    if prev_word.is_empty() {
        return false;
    }
    if glued_alnum {
        return true;
    }
    if prev_word.len() > 1 && is_stopword(&prev_word) {
        return false;
    }
    !(following_word.len() > 1
        && is_stopword(following_word)
        && !is_prose_tail_word(following_word))
}

/// The word after a glyph in the original text, plus
/// whether alphanumeric material is glued straight
/// onto the glyph. Entity/escape/percent spellings
/// decode, bounded, so an encoded stopword tail
/// judges like its literal twin.
fn following_word_original(text: &str) -> (bool, String) {
    let mut glued_alnum = text
        .chars()
        .next()
        .map(|c| c.is_alphanumeric())
        .unwrap_or(false);
    let mut word = String::new();
    let mut rest = text.trim_start_matches(|c| matches!(c, ' ' | '\n' | '\t' | '\r'));
    if rest.len() != text.len() {
        glued_alnum = false;
    }
    while word.chars().count() < 24 {
        let Some(c) = rest.chars().next() else {
            break;
        };
        if c.is_alphanumeric() && !is_alphanumeric_wrapper_glyph(c) && !is_hostile_format(c) {
            word.push(fold_char(c).to_ascii_lowercase());
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let decoded = if matches!(c, '&' | '\\') {
            decode_entity_or_escape(rest, 0)
        } else if c == '%'
            && rest.len() > 2
            && rest.as_bytes()[1].is_ascii_hexdigit()
            && rest.as_bytes()[2].is_ascii_hexdigit()
        {
            let v = u8::from_str_radix(&rest[1..3], 16).unwrap_or(0);
            (v.is_ascii_graphic() || v == b' ').then_some((v as char, 3))
        } else {
            None
        };
        match decoded {
            Some((d, consumed))
                if d.is_alphanumeric()
                    && !is_alphanumeric_wrapper_glyph(d)
                    && !is_hostile_format(d) =>
            {
                if word.is_empty() && rest.len() == text.len() {
                    glued_alnum = true;
                }
                word.push(fold_char(d).to_ascii_lowercase());
                rest = &rest[consumed..];
            }
            _ => break,
        }
    }
    (glued_alnum, word)
}

/// As `following_word_original`, over the normalised
/// view (the collapse pass).
fn following_word_norm(norm: &[Norm]) -> (bool, String) {
    let glued_alnum = norm
        .first()
        .map(|n| n.ch.is_alphanumeric())
        .unwrap_or(false);
    let word: String = norm
        .iter()
        .skip_while(|n| matches!(n.ch, ' ' | '\n'))
        .take_while(|n| n.ch.is_alphanumeric())
        .take(24)
        .map(|n| fold_char(n.ch).to_ascii_lowercase())
        .collect();
    let glued_alnum = glued_alnum
        && norm
            .first()
            .map(|n| !matches!(n.ch, ' ' | '\n'))
            .unwrap_or(false);
    (glued_alnum, word)
}

/// Glued between alphanumeric neighbours: split-key
/// join material (combining/hostile format inside a
/// word is dropped in the normalised view).
fn internal_at(text: &str, start: usize, end: usize) -> bool {
    let word_glyph =
        |c: char| c.is_alphanumeric() && !is_alphanumeric_wrapper_glyph(c) && !is_hostile_format(c);
    text[..start]
        .chars()
        .next_back()
        .map(word_glyph)
        .unwrap_or(false)
        && text[end..].chars().next().map(word_glyph).unwrap_or(false)
}

/// Build the normalised view. Percent-escapes decode to the
/// character they encode (`password%3D…`, `%70assword=…`,
/// `Bearer%20…`); a decoded `%` followed by a hex pair
/// decodes again, so double/triple encoding cannot hide a
/// separator. Decoded controls become spaces (separators),
/// decoded non-ASCII becomes a replacement char (it can
/// only be value bytes, never key letters).
fn norm_stream(text: &str) -> Vec<Norm> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(text.len().min(4_096));
    let mut i = 0usize;
    while i < text.len() {
        if bytes[i] == b'&' || bytes[i] == b'\\' {
            if let Some((ch, consumed)) = decode_entity_or_escape(text, i) {
                out.push(Norm {
                    ch: norm_fold_at(ch, {
                        let (glued, following) = following_word_original(&text[i + consumed..]);
                        badge_after_word(&out, glued, &following)
                    }),
                    start: i,
                    end: i + consumed,
                });
                i += consumed;
                continue;
            }
        }
        // Legacy `%uXXXX` encoding.
        if bytes[i] == b'%'
            && bytes.get(i + 1) == Some(&b'u')
            && i + 5 < text.len()
            && text.as_bytes()[i + 2..i + 6]
                .iter()
                .all(|b| b.is_ascii_hexdigit())
        {
            if let Ok(v) = u32::from_str_radix(&text[i + 2..i + 6], 16) {
                if let Some(ch) = char::from_u32(v) {
                    out.push(Norm {
                        ch: norm_fold_at(ch, {
                            let (glued, following) = following_word_original(&text[i + 6..]);
                            badge_after_word(&out, glued, &following)
                        }),
                        start: i,
                        end: i + 6,
                    });
                    i += 6;
                    continue;
                }
            }
        }
        if bytes[i] == b'%' && i + 2 < text.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let mut decoded = hi * 16 + lo;
                let mut consumed = 3usize;
                while decoded == b'%' {
                    let j = i + consumed;
                    if j + 1 >= text.len() {
                        break;
                    }
                    match (hex_val(bytes[j]), hex_val(bytes[j + 1])) {
                        (Some(hi), Some(lo)) => {
                            decoded = hi * 16 + lo;
                            consumed += 2;
                        }
                        _ => break,
                    }
                }
                // Interleaved layers: `%26%2361%3B` decodes
                // to `&#61;`, which is `=`. If the percent
                // layer produced `&`, try an entity body in
                // what follows.
                if decoded == b'&' {
                    let rest = &text[i + consumed..];
                    if let Some((ch, extra)) = decode_entity_body(rest) {
                        out.push(Norm {
                            ch: norm_fold_at(ch, {
                                let (glued, following) =
                                    following_word_original(&text[i + consumed + extra..]);
                                badge_after_word(&out, glued, &following)
                            }),
                            start: i,
                            end: i + consumed + extra,
                        });
                        i += consumed + extra;
                        continue;
                    }
                }
                let ch = if decoded.is_ascii_graphic() || decoded == b' ' {
                    decoded as char
                } else if decoded < 0x20 {
                    ' '
                } else {
                    '\u{fffd}'
                };
                out.push(Norm {
                    ch: norm_fold_char(ch),
                    start: i,
                    end: i + consumed,
                });
                i += consumed;
                continue;
            }
        }
        let c = text[i..].chars().next().unwrap_or('\u{fffd}');
        let internal =
            (c > '\u{b1}' || is_hostile_format(c)) && internal_at(text, i, i + c.len_utf8());
        if (is_combining_mark(c) || is_hostile_format(c)) && internal {
            // Join split keys for matching; untouched output
            // keeps the original bytes via span mapping. A
            // mark at a word boundary is wrapper material
            // (enclosing-mark spellings judge like symbol
            // twins), not a diacritic to strip.
            i += c.len_utf8();
            continue;
        }
        if is_hostile_format(c)
            && out
                .last()
                .map(|n| n.ch == '\u{2605}' && n.end == i)
                .unwrap_or(false)
        {
            // A hostile-format run is one wrapper glyph,
            // not a marker flood to walk per glyph.
            if let Some(last) = out.last_mut() {
                last.end = i + c.len_utf8();
            }
            i += c.len_utf8();
            continue;
        }
        // Tabs are separators; newlines stay distinct so
        // credential consumption can stop at the original
        // line end instead of eating the rest of a log.
        let c = if c == '\t' {
            ' '
        } else if c == '\r' {
            '\n'
        } else {
            c
        };
        out.push(Norm {
            ch: norm_fold_at(
                c,
                (is_alphanumeric_wrapper_glyph(c) || is_hostile_format(c)) && {
                    let (glued, following) = following_word_original(&text[i + c.len_utf8()..]);
                    badge_after_word(&out, glued, &following)
                },
            ),
            start: i,
            end: i + c.len_utf8(),
        });
        i += c.len_utf8();
    }
    // Repeat: triple-encoded separators
    // (`password&amp;amp;#61;…`) collapse one layer per pass.
    let mut collapsed = out;
    for _ in 0..3 {
        let before = collapsed.len();
        collapsed = collapse_norm_entities(collapsed);
        if collapsed.len() == before {
            break;
        }
    }
    collapsed
}

/// Second normalisation pass: entity/escape sequences that
/// only appear after percent decoding (`%26%2361%3B` ->
/// `&#61;` -> `=`) collapse into one normalised character
/// spanning the whole original sequence.
fn collapse_norm_entities(norm: Vec<Norm>) -> Vec<Norm> {
    let mut out: Vec<Norm> = Vec::with_capacity(norm.len());
    let mut i = 0usize;
    while i < norm.len() {
        if matches!(norm[i].ch, '&' | '\\') && i + 1 < norm.len() {
            let window: String = norm[i..(i + 40).min(norm.len())]
                .iter()
                .map(|n| n.ch)
                .collect();
            if let Some((ch, consumed)) = decode_entity_or_escape(&window, 0) {
                if consumed > 1 && i + consumed <= norm.len() {
                    out.push(Norm {
                        ch: norm_fold_at(ch, {
                            let (glued, following) = following_word_norm(&norm[i + consumed..]);
                            badge_after_word(&out, glued, &following)
                        }),
                        start: norm[i].start,
                        end: norm[i + consumed - 1].end,
                    });
                    i += consumed;
                    continue;
                }
            }
        }
        out.push(norm[i]);
        i += 1;
    }
    out
}

fn starts_with_norm(norm: &[Norm], at: usize, pat: &str) -> bool {
    pat.chars()
        .enumerate()
        .all(|(k, p)| norm.get(at + k).map(|n| n.ch) == Some(p))
}

/// Redact secret shapes in already-sanitised single-line
/// text. Pure, total and bounded by the input length.
fn redact_secrets(text: &str, ctx: &Ctx) -> String {
    redact_secrets_spans(text, ctx).0
}

/// As `redact_secrets`, plus the replaced byte spans in the
/// original text — the position-aware cap emits by original
/// offset so shrinkage cannot pull beyond-cap material in.
fn redact_secrets_spans(text: &str, ctx: &Ctx) -> (String, Vec<(usize, usize)>) {
    let norm = norm_stream(text);
    let mut out = String::with_capacity(text.len().min(4_096));
    let mut spans = Vec::new();
    let mut copied = 0usize;
    let mut i = 0usize;
    while i < norm.len() {
        match match_secret(text, &norm, i, ctx) {
            Some((replace_start, replace_end, next)) if replace_end > replace_start => {
                // A span may start before the scan index
                // (email judged at the `@`); clamp to what
                // has already been emitted so an overlap
                // with a prior replacement cannot rewind.
                let start_byte = norm[replace_start].start.max(copied);
                out.push_str(&text[copied..start_byte]);
                out.push_str(REDACTED);
                spans.push((start_byte, norm[replace_end - 1].end));
                copied = norm[replace_end - 1].end;
                i = next.max(i + 1);
            }
            _ => i += 1,
        }
    }
    out.push_str(&text[copied..]);
    (out, spans)
}

/// Try to match a secret shape at normalised index `i`.
/// Returns `(replace_start, replace_end, next)` in
/// normalised indices; the replaced span becomes
/// `[redacted]` and scanning resumes at `next`.
fn match_secret(text: &str, norm: &[Norm], i: usize, ctx: &Ctx) -> Option<(usize, usize, usize)> {
    // Email with a local part longer than the token judging
    // window: judged from the `@` with a bounded lookback,
    // so the whole address redacts instead of leaking past
    // the window. (Shorter addresses are caught whole at
    // the token start and never reach here.)
    if norm[i].ch == '@' {
        return match_email_at(norm, i);
    }
    // Shapes only start at a boundary: inside a word, the
    // token starting earlier is the unit that gets judged.
    if i > 0 && norm[i - 1].ch.is_alphanumeric() {
        // Buried key fused to a prefix (`éé…password=…`,
        // `xxxxpassword=…`): still judge the key here.
        let buried = [
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "token",
            "secret",
            "apikey",
            "bearer",
            "cookie",
            "authorization",
            "session",
            "credential",
            "credentials",
            "otp",
            "csrf",
            "xsrf",
            "totp",
            "signature",
            "psk",
            "auth",
            "digest",
            "nonce",
        ]
        .iter()
        .any(|k| {
            starts_with_norm(norm, i, k)
                && norm
                    .get(i + k.len())
                    .map(|n| !n.ch.is_alphanumeric())
                    .unwrap_or(false)
        });
        if !buried {
            return None;
        }
    }
    // PEM private-key blocks: everything after the header
    // is key material.
    if starts_with_norm(norm, i, "-----begin")
        || (starts_with_norm(norm, i, "begin ")
            && (0..32).any(|k| starts_with_norm(norm, i + k, "private key")))
    {
        return Some((i, norm.len(), norm.len()));
    }
    // Bare planted marker shielding a tail:
    // `[redacted] hunter2secret`, `[REDACTED]/hunter2secret`.
    // The marker alone (or before benign prose) stands.
    if let Some(marker_len) = placeholder_at(norm, i) {
        let after = i + marker_len;
        if marker_tail_is_secret(norm, i, after) {
            let end = marker_tail_end(norm, after);
            return Some((i, end, end));
        }
        // No shielding tail: fall through to the other
        // matchers — a bare-word placeholder can be an
        // email local part (`hidden@example.com`) and must
        // not block the email shape.
    }
    if let Some(m) = match_pii_shape(norm, i) {
        return Some(m);
    }
    if let Some(m) = match_url_userinfo(norm, i) {
        return Some(m);
    }
    if let Some(m) = match_bare_userinfo(norm, i) {
        return Some(m);
    }
    if let Some(m) = match_home_path(norm, i) {
        return Some(m);
    }
    if let Some(m) = match_glued(norm, i, ctx) {
        return Some(m);
    }
    if let Some(m) = match_key_value(norm, i, ctx) {
        return Some(m);
    }
    match_token_shape(text, norm, i)
}

/// Characters that may appear in an email local part, for
/// judging and span extension alike — one shared set, so
/// the two cannot drift (a symbol-final local part the
/// extension claimed but judging rejected leaked whole,
/// and vice versa). RFC atext minus the quote delimiters
/// this engine treats as wrappers and minus the
/// structured delimiters `& = ? # |`: in log/query text
/// those are field boundaries, not local-part glue, so
/// extension stops at them (`note=hello&alice@example.com`
/// keeps the preceding field) and the segment after them
/// is judged as the address (`alice#tag@example.com`
/// redacts `tag@example.com`, host included).
fn is_email_local_char(ch: char) -> bool {
    ch.is_alphanumeric()
        || matches!(
            ch,
            '.' | '_' | '%' | '+' | '-' | '!' | '$' | '*' | '^' | '{' | '}' | '~'
        )
}

/// Email shape judged at the `@` (index `at`): bounded
/// lookback over the local part (at most 1024 chars) and a
/// bounded host scan. Returns a span starting at the local
/// part, which may precede the current scan index.
fn match_email_at(norm: &[Norm], at: usize) -> Option<(usize, usize, usize)> {
    // Only the final `@` of a run can judge an address:
    // walking back over the whole run at every `@` is
    // quadratic on an `@` flood (`a`×20k + `@`×20k).
    // Non-final positions bail in O(1); the final one
    // walks the run once.
    if norm.get(at + 1).map(|n| n.ch) == Some('@') {
        return None;
    }
    // A decoded separator glued to the real `@`
    // (`alice%40@example.com` normalises to
    // `alice@@example.com`) is part of the address, not a
    // boundary that strands the local part: skip the `@`
    // run before judging the local part.
    let mut start = at;
    while start > 0 && norm[start - 1].ch == '@' {
        start -= 1;
    }
    // Judging lookback uses the same local-part charset as
    // span extension: a symbol-final local part
    // (`alice!@example.com`) is judged, not stranded.
    while start > 0 && at - start < 1024 && is_email_local_char(norm[start - 1].ch) {
        start -= 1;
    }
    // A local part running past the lookback bound is
    // still an address: fail closed on the bounded span
    // rather than bailing on its (unseen) first character.
    let over_bound = at - start >= 1024 && start > 0 && norm[start - 1].ch.is_alphanumeric();
    // Malformed label material still judges: dot-final
    // local (`alice.@…`), dot-initial local and
    // dot/hyphen-initial host (`alice@.example.com`,
    // `alice@-example.com`) are identity shapes with
    // broken labels, not prose — label validity must not
    // expire the judgement. Only the category (local
    // material, `@`, host material) decides.
    let _ = over_bound;
    if start == at || !norm[start..at].iter().any(|n| n.ch.is_alphanumeric()) {
        return None;
    }
    let mut end = at + 1;
    while end < norm.len()
        && end - at <= 256
        && (norm[end].ch.is_alphanumeric() || matches!(norm[end].ch, '.' | '-'))
    {
        end += 1;
    }
    while end > at + 1 && matches!(norm[end - 1].ch, '.' | '-') {
        end -= 1;
    }
    let host = &norm[at + 1..end];
    if host.len() < 2 || !host.iter().any(|n| n.ch.is_alphanumeric()) {
        return None;
    }
    // Judged: extend the span to the real local-part start
    // and host end. The 1,024/256 caps bound judging work,
    // not consumption — capping the span left most of a
    // 2,000-char local part standing in the output.
    // Consumption resumes at `end`, so the extension walks
    // are not rescanned.
    while start > 0 && is_email_local_char(norm[start - 1].ch) {
        start -= 1;
    }
    while end < norm.len() && (norm[end].ch.is_alphanumeric() || matches!(norm[end].ch, '.' | '-'))
    {
        end += 1;
    }
    while end > at + 1 && matches!(norm[end - 1].ch, '.' | '-') {
        end -= 1;
    }
    Some((start, end, end))
}

/// IBAN / payment-card / SSN shapes, checksum/range
/// validated so innocent numbers survive. Spaced and
/// hyphen-grouped forms included.
fn match_pii_shape(norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    // SSN: ddd-dd-dddd with valid ranges.
    if norm[i].ch.is_ascii_digit()
        && i + 11 <= norm.len()
        && norm[i + 3].ch == '-'
        && norm[i + 6].ch == '-'
        && [0, 1, 2, 4, 5, 7, 8, 9, 10]
            .iter()
            .all(|&k| norm[i + k].ch.is_ascii_digit())
        && norm
            .get(i + 11)
            .map(|n| !n.ch.is_ascii_digit())
            .unwrap_or(true)
    {
        let area: u32 = norm[i..i + 3]
            .iter()
            .map(|n| n.ch.to_digit(10).unwrap_or(0))
            .fold(0, |a, d| a * 10 + d);
        let group: u32 = norm[i + 4..i + 6]
            .iter()
            .map(|n| n.ch.to_digit(10).unwrap_or(0))
            .fold(0, |a, d| a * 10 + d);
        let serial: u32 = norm[i + 7..i + 11]
            .iter()
            .map(|n| n.ch.to_digit(10).unwrap_or(0))
            .fold(0, |a, d| a * 10 + d);
        if area != 0 && area != 666 && area < 900 && group != 0 && serial != 0 {
            return Some((i, i + 11, i + 11));
        }
    }
    // Payment card: 13-19 digits, optionally space/hyphen
    // grouped, Luhn-valid. Backtracks to the longest valid
    // prefix: grouped material after the card (a year, a
    // second number) must not absorb it into a non-match.
    if norm[i].ch.is_ascii_digit() {
        let mut end = i;
        let mut digits: Vec<(u32, usize)> = Vec::new(); // (digit, end index)
        while end < norm.len() && end - i < 40 {
            let ch = norm[end].ch;
            if ch.is_ascii_digit() {
                digits.push((ch.to_digit(10).unwrap_or(0), end + 1));
                end += 1;
            } else if matches!(ch, ' ' | '-')
                && digits.len() >= 4
                && norm
                    .get(end + 1)
                    .map(|n| n.ch.is_ascii_digit())
                    .unwrap_or(false)
            {
                end += 1;
            } else {
                break;
            }
        }
        let luhn = |count: usize| {
            let mut sum = 0u32;
            for (idx, (d, _)) in digits[..count].iter().rev().enumerate() {
                let mut v = *d;
                if idx % 2 == 1 {
                    v *= 2;
                    if v > 9 {
                        v -= 9;
                    }
                }
                sum += v;
            }
            sum % 10 == 0
        };
        // Prefer a candidate ending at a group boundary,
        // then any longest valid prefix.
        for boundary_only in [true, false] {
            for count in (13..=digits.len().min(19)).rev() {
                let cand_end = digits[count - 1].1;
                let at_boundary = norm
                    .get(cand_end)
                    .map(|n| !n.ch.is_ascii_digit())
                    .unwrap_or(true);
                if boundary_only && !at_boundary {
                    continue;
                }
                if luhn(count) {
                    return Some((i, cand_end, cand_end));
                }
            }
        }
    }
    // IBAN: CCdd + 11-30 alphanumerics, optionally grouped
    // in fours, mod-97 valid. Backtracks to the longest
    // valid prefix so following grouped material (a spaced
    // word) cannot absorb it into a non-match.
    if norm[i].ch.is_ascii_alphabetic()
        && norm
            .get(i + 1)
            .map(|n| n.ch.is_ascii_alphabetic())
            .unwrap_or(false)
        && norm
            .get(i + 2)
            .map(|n| n.ch.is_ascii_digit())
            .unwrap_or(false)
        && norm
            .get(i + 3)
            .map(|n| n.ch.is_ascii_digit())
            .unwrap_or(false)
    {
        let mut end = i;
        let mut compact: Vec<(char, usize)> = Vec::new(); // (char, end index)
        while end < norm.len() && end - i < 48 {
            let ch = norm[end].ch;
            if ch.is_ascii_alphanumeric() {
                compact.push((ch, end + 1));
                end += 1;
            } else if ch == ' '
                && compact.len() >= 4
                && norm
                    .get(end + 1)
                    .map(|n| n.ch.is_ascii_alphanumeric())
                    .unwrap_or(false)
            {
                end += 1;
            } else {
                break;
            }
        }
        let mod97 = |count: usize| {
            let mut rem = 0u32;
            for (ch, _) in compact[4..count].iter().chain(compact[..4].iter()) {
                if ch.is_ascii_digit() {
                    rem = (rem * 10 + ch.to_digit(10).unwrap_or(0)) % 97;
                } else {
                    let v = *ch as u32 - 'a' as u32 + 10;
                    rem = (rem * 10 + v / 10) % 97;
                    rem = (rem * 10 + v % 10) % 97;
                }
            }
            rem == 1
        };
        for boundary_only in [true, false] {
            for count in (15..=compact.len().min(34)).rev() {
                let cand_end = compact[count - 1].1;
                let at_boundary = norm
                    .get(cand_end)
                    .map(|n| !n.ch.is_ascii_alphanumeric())
                    .unwrap_or(true);
                if boundary_only && !at_boundary {
                    continue;
                }
                if mod97(count) {
                    return Some((i, cand_end, cand_end));
                }
            }
        }
    }
    None
}

/// `scheme://user:pass@host` — redact the userinfo, keep
/// scanning the host/path/query (sensitive query params are
/// caught as key=value). An authority with a non-port colon
/// and no `@` is a truncated userinfo (`scheme://user:pass`
/// cut at a cap) and is redacted whole; `host:8080` is not.
fn match_url_userinfo(norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    if !norm[i].ch.is_ascii_alphabetic() {
        return None;
    }
    let mut j = i + 1;
    while j < norm.len()
        && j - i <= 16
        && (norm[j].ch.is_ascii_alphanumeric() || matches!(norm[j].ch, '+' | '-' | '.'))
    {
        j += 1;
    }
    if !starts_with_norm(norm, j, "://") {
        return None;
    }
    let authority_start = j + 3;
    // No authority cap: a capped scan that matched would
    // resume mid-secret. The scheme boundary is visited
    // once, so scanning to the real authority end is linear.
    let mut end = authority_start;
    while end < norm.len()
        && !matches!(
            norm[end].ch,
            '/' | '?' | '#' | ' ' | '\n' | '"' | '\'' | '<' | '>' | '|' | ')' | ']' | '}'
        )
    {
        end += 1;
    }
    if end == authority_start {
        return None;
    }
    if let Some(at) = (authority_start..end).rev().find(|&k| norm[k].ch == '@') {
        if at > authority_start {
            return Some((authority_start, at, at + 1));
        }
        return None;
    }
    if let Some(colon) = (authority_start..end).find(|&k| norm[k].ch == ':') {
        let suffix = &norm[colon + 1..end];
        let is_port =
            !suffix.is_empty() && suffix.len() <= 5 && suffix.iter().all(|n| n.ch.is_ascii_digit());
        if !is_port {
            return Some((authority_start, end, end));
        }
    }
    // Unclosed authority that is itself credential-shaped
    // (`https://hunter2secret`, `password://hunter2secret`):
    // a dotted host or a plain name survives.
    let authority = &norm[authority_start..end];
    if authority.len() >= 8
        && authority.iter().all(|n| n.ch.is_alphanumeric())
        && authority.iter().any(|n| n.ch.is_ascii_digit())
        && authority.iter().any(|n| n.ch.is_ascii_alphabetic())
    {
        return Some((authority_start, end, end));
    }
    None
}

/// Protocol-relative and bare userinfo (residuals): the
/// scheme form above missed `//alice:hunter2@host`,
/// `alice:hunter2@host`, any-separator variants
/// (`alice;hunter2@host`, `alice|hunter2@host`,
/// `alice=hunter2@host`) and userinfo behind a path
/// (`/mnt/alice:hunter2@host`). Redact the userinfo segment
/// only, keeping `@host` for context like the scheme form.
/// A bare `alice@host` (no separator) is the email shape,
/// judged by `match_token_shape`.
fn match_bare_userinfo(norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    // Protocol-relative authority: `//user[:pass]@host`, or
    // a truncated `//user:pass` with no `@` yet.
    if starts_with_norm(norm, i, "//") {
        let authority_start = i + 2;
        let mut end = authority_start;
        while end < norm.len()
            && !matches!(
                norm[end].ch,
                '/' | '?' | '#' | ' ' | '\n' | '"' | '\'' | '<' | '>' | '|' | ')' | ']' | '}'
            )
        {
            end += 1;
        }
        if end == authority_start {
            return None;
        }
        if let Some(at) = (authority_start..end).rev().find(|&k| norm[k].ch == '@') {
            if at > authority_start {
                return Some((authority_start, at, at + 1));
            }
            return None;
        }
        if let Some(colon) = (authority_start..end).find(|&k| norm[k].ch == ':') {
            let suffix = &norm[colon + 1..end];
            let is_port = !suffix.is_empty()
                && suffix.len() <= 5
                && suffix.iter().all(|n| n.ch.is_ascii_digit());
            if !is_port {
                return Some((authority_start, end, end));
            }
        }
        return None;
    }
    if !norm[i].ch.is_alphanumeric() && norm[i].ch != '/' {
        return None;
    }
    // Scan the token for its last `@`. Segment-local when
    // preceded by `/` (slash floods stay linear: each
    // segment is judged once, not rescanned from every
    // boundary); otherwise to the real token end so a
    // matched userinfo is never resumed mid-secret.
    let segment_local = i > 0 && norm[i - 1].ch == '/';
    // Bounded judging window (256): rescanning to the
    // token end at every separator boundary (`a./a-/a:`
    // repeats) is quadratic. A userinfo longer than the window is
    // judged from a later boundary inside it, and the
    // token-shape colon/generic rules cover the long forms.
    let mut end = i;
    while end < norm.len()
        && end - i < 256
        && !matches!(norm[end].ch, ' ' | '\n' | ',' | '"' | '\'' | '<' | '>')
        && !(segment_local && norm[end].ch == '/' && end > i)
    {
        end += 1;
    }
    let at = (i..end).rev().find(|&k| norm[k].ch == '@')?;
    // Host after `@`: plausible host chars up to a path /
    // query / fragment, or a truncated empty host.
    let mut host_end = at + 1;
    while host_end < end && !matches!(norm[host_end].ch, '/' | '?' | '#') {
        host_end += 1;
    }
    let host = &norm[at + 1..host_end];
    let host_ok = host.is_empty()
        || (host.iter().any(|n| n.ch.is_alphanumeric())
            && host
                .iter()
                .all(|n| n.ch.is_alphanumeric() || matches!(n.ch, '.' | '-' | ':')));
    if !host_ok {
        return None;
    }
    // Userinfo segment: after the last `/` before `@`.
    let segment_start = (i..at)
        .rev()
        .find(|&k| norm[k].ch == '/')
        .map(|k| k + 1)
        .unwrap_or(i);
    let segment = &norm[segment_start..at];
    let sep = segment
        .iter()
        .position(|n| matches!(n.ch, ':' | ';' | '|' | '=' | '+' | '#' | '?' | '&' | '\\'))?;
    let (user, secret) = (&segment[..sep], &segment[sep + 1..]);
    // A dotted host makes this email-shaped, not bare
    // userinfo with a context host to keep: structured
    // separators (`= & ? # | +`) are field boundaries, so
    // the segment after them is the address
    // (`note=hello&alice@example.com` keeps `note=hello&`,
    // `alice+tag@example.com` is one address) and the
    // email matcher owns it. Judging it as userinfo here
    // replaced only the local segment and left
    // `@example.com` standing.
    // A credential-shaped secret segment with no further
    // structured delimiter is userinfo, not an email
    // segment (`alice|hunter2x@example.com` — the user
    // name goes too); a plain-word segment, or one
    // containing another field boundary
    // (`note=hello&alice@…`), defers to the email matcher.
    let secret_shaped = {
        let has_digit = secret.iter().any(|n| n.ch.is_ascii_digit());
        let has_letter = secret.iter().any(|n| n.ch.is_ascii_alphabetic());
        let has_symbol = secret.iter().any(|n| !n.ch.is_alphanumeric());
        (has_digit && has_letter && secret.len() >= 6)
            || (has_symbol && secret.len() >= 8)
            || secret.len() >= 16
            || (has_digit && !has_letter && !has_symbol && secret.len() >= 6)
    };
    // Defer only when the segment actually judges as an
    // email: a malformed dotted host (`@.example.com`,
    // `@-example.com`) or dot-final local (`tag.@…`) is
    // rejected by the email matcher, so deferring there
    // leaked the whole shape. Validity is the email
    // category (non-empty labels, no leading/trailing
    // dot/hyphen), not the dotted shape alone.
    let email_judges = {
        let local_start = segment
            .iter()
            .rposition(|n| matches!(n.ch, '=' | '&' | '?' | '#' | '|' | '+'))
            .map(|k| k + 1)
            .unwrap_or(0);
        let local = &segment[local_start..];
        let local_ok = !local.is_empty()
            && local.iter().any(|n| n.ch.is_alphanumeric())
            && !matches!(local.first().map(|n| n.ch), Some('.'))
            && !matches!(local.last().map(|n| n.ch), Some('.'))
            && local.iter().all(|n| is_email_local_char(n.ch));
        let host_ok = host.iter().any(|n| n.ch == '.')
            && host.split(|n| n.ch == '.').all(|label| {
                !label.is_empty()
                    && label.iter().any(|n| n.ch.is_alphanumeric())
                    && !matches!(label.first().map(|n| n.ch), Some('-'))
                    && !matches!(label.last().map(|n| n.ch), Some('-'))
                    && label.iter().all(|n| n.ch.is_alphanumeric() || n.ch == '-')
            });
        local_ok && host_ok
    };
    if email_judges
        && matches!(segment[sep].ch, '=' | '&' | '?' | '#' | '|' | '+')
        && (!secret_shaped
            || secret
                .iter()
                .any(|n| matches!(n.ch, '=' | '&' | '?' | '#' | '|' | '+')))
    {
        return None;
    }
    let user_ok = !user.is_empty()
        && user
            .iter()
            .all(|n| n.ch.is_alphanumeric() || matches!(n.ch, '.' | '_' | '%' | '-'));
    if !user_ok || secret.is_empty() {
        return None;
    }
    // Marker-value continuation: `user:[redacted]@host
    // SECRET` — a planted marker in userinfo does not
    // shield the tail; consume to a structural delimiter.
    let secret_text: String = secret.iter().map(|n| n.ch).collect();
    if matches!(
        secret_text.as_str(),
        "[redacted]" | "<redacted>" | "[hidden]"
    ) {
        let mut tail = at;
        while tail < norm.len()
            && !matches!(
                norm[tail].ch,
                '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|'
            )
        {
            tail += 1;
        }
        return Some((segment_start, tail, tail));
    }
    // Dotted host (`alice:tag@example.com`): email-shaped,
    // so the host is part of the identity and goes too;
    // only a bare server host is kept for context.
    if host.iter().any(|n| n.ch == '.') {
        return Some((segment_start, host_end, host_end));
    }
    Some((segment_start, at, at + 1))
}

/// Home-directory and UNC paths name the account and often
/// the secret file: redact the whole path token.
fn match_home_path(norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    let prefixed = [
        "/home/",
        "/var/home/",
        "/export/home/",
        "/users/",
        "/root/",
        "~/",
        "c:/users/",
        "c:\\users\\",
        "\\\\",
    ]
    .iter()
    .any(|p| starts_with_norm(norm, i, p));
    // Secret directory buried in a longer path token
    // (`/mnt/.ssh/…`, `/<long prefix>/.ssh/…`): judged at
    // the segment boundary itself, so no lookahead scan
    // (rescanning the path at every slash is quadratic,
    // and a capped lookahead leaks past the cap).
    let buried_dir = [
        "/home/", "/users/", "/.ssh/", "/.aws/", "/.gnupg/", "/.ssh", "/.aws", "/.gnupg",
    ]
    .iter()
    .any(|d| {
        starts_with_norm(norm, i, d)
            && (d.ends_with('/')
                || norm
                    .get(i + d.len())
                    .map(|n| !n.ch.is_alphanumeric())
                    .unwrap_or(true))
    });
    let tilde_user =
        norm[i].ch == '~' && norm.get(i + 1).map(|n| n.ch.is_alphanumeric()) == Some(true) && {
            let mut j = i + 1;
            while j < norm.len()
                && (norm[j].ch.is_alphanumeric() || matches!(norm[j].ch, '.' | '_' | '-'))
            {
                j += 1;
            }
            norm.get(j).map(|n| n.ch) == Some('/')
        };
    if !prefixed && !tilde_user && !buried_dir {
        return None;
    }
    // Require a segment after the prefix (`/home/` alone is
    // not an account path).
    let mut end = i;
    while end < norm.len()
        && !matches!(
            norm[end].ch,
            ' ' | '\n' | '"' | '\'' | '<' | '>' | '|' | ')' | ']' | '}' | ','
        )
    {
        end += 1;
    }
    if end - i <= 6 {
        return None;
    }
    Some((i, end, end))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    /// Bearer/Basic/Negotiate/NTLM: single-token value.
    Scheme,
    /// Digest: parameter list value, consumed whole.
    Digest,
    /// Authorization/Cookie headers: value consumed whole.
    Header,
    /// Password/passphrase: spaced value consumed to a
    /// delimiter so the passphrase tail cannot leak.
    Password,
    /// PIN/OTP/code: implicit value must contain a digit.
    Code,
    /// Token/secret/api-key/etc: single-token value.
    Single,
}

struct KeyClass {
    kind: KeyKind,
    /// Compound key (`db_password`, `mary token`): implicit
    /// (separator-free) values are only trusted when every
    /// key word is a qualifier, so a name ending in a
    /// sensitive word does not eat the next name word.
    compound: bool,
    qualifier_ok: bool,
    /// `Session: GNOME` is a desktop name, not a secret.
    plain_desktop: bool,
    /// Identity keys (`user`, `client_id`, `*_key_id`):
    /// only `=`/`:` count as explicit separators, so
    /// `/run/media/user/USB` survives.
    identity: bool,
    /// Weak qualifier keys (`api`, `auth`, `key`, `code`,
    /// `sid`, `refresh`, `private`): credential position
    /// arms on any non-stopword follower, letters-only
    /// included; only the stopword follower stands
    /// (`auth/login`). Ordinary path followers arm
    /// fail-closed (benign conflict flagged in the PR).
    path_weak: bool,
    /// `api`/`refresh`/`private`: qualifier words whose
    /// `=`/`:` stopword value is config (`api=true`).
    qualifier_only: bool,
}

fn classify_key(
    normalized: &str,
    norm: &[Norm],
    words: &[(usize, usize)],
    ctx: &Ctx,
) -> Option<KeyClass> {
    // Numbered/plural keys classify as their base key:
    // `password1`, `passwords`, `token_1`, `api_keys`.
    // (The generic `key=value` fallback masked these in
    // `=` form; colon/space forms leaked.)
    let base = normalized.trim_end_matches(|c: char| c.is_ascii_digit());
    let base = base.strip_suffix('s').unwrap_or(base);
    let base = base.trim_end_matches(|c: char| c.is_ascii_digit());
    if base.len() >= 3 && base != normalized {
        if let Some(class) = classify_key(base, norm, words, ctx) {
            return Some(class);
        }
    }
    // Extra keys also match camelCase/compound forms:
    // `myVaultRef:` for extra key `vault_ref`.
    // First/last-byte gate: exact and prefixed forms share
    // the extra key's first byte, suffixed forms its last,
    // so most prefixes skip the per-key string compares
    // (this runs for every phrase prefix at every boundary).
    let first_byte = normalized.as_bytes().first().copied();
    let last_byte = normalized.as_bytes().last().copied();
    if ctx.extra_keys.iter().any(|k| {
        (k.as_bytes().first().copied() == first_byte
            && (k == normalized
                || (normalized.len() > k.len()
                    && normalized.starts_with(k.as_str())
                    && matches!(
                        &normalized[k.len()..],
                        "id" | "key" | "token" | "value" | "secret" | "password" | "code"
                    ))))
            // Camel/compound forms need a real qualifier:
            // `myVaultRef` / `vault_ref_id` match `vault_ref`,
            // a one-letter affix (`vaultrefx`) does not.
            || (k.as_bytes().last().copied() == last_byte
                && normalized.len() > k.len() + 1
                && normalized.ends_with(k.as_str()))
    }) {
        let kind = if normalized.contains("password") || normalized.contains("passphrase") {
            KeyKind::Password
        } else {
            KeyKind::Single
        };
        return Some(KeyClass {
            kind,
            compound: false,
            qualifier_ok: true,
            plain_desktop: false,
            identity: false,
            path_weak: false,
            qualifier_only: false,
        });
    }
    // Digest context-only parameters: innocent names that
    // are sensitive inside a Digest exchange.
    if ctx.digest_context
        && normalized.len() <= 9
        && matches!(
            normalized,
            "username"
                | "realm"
                | "uri"
                | "qop"
                | "nc"
                | "algorithm"
                | "domain"
                | "stale"
                | "charset"
                | "userhash"
        )
    {
        return Some(KeyClass {
            kind: KeyKind::Single,
            compound: false,
            qualifier_ok: true,
            plain_desktop: false,
            identity: false,
            path_weak: false,
            qualifier_only: false,
        });
    }
    // Exact table in a hash map: this runs at every word
    // boundary, and a 60-arm string match per key-phrase
    // prefix made separator floods (`a.` repeats) slow.
    // The pair table gates the hash lookup on the prefix's
    // first/last bytes (built from the same names, so it
    // cannot drift): most flood prefixes share no
    // first/last pair with any exact name.
    static EXACT: std::sync::OnceLock<std::collections::HashMap<&'static str, KeyKind>> =
        std::sync::OnceLock::new();
    let exact_map = {
        EXACT.get_or_init(|| {
            let mut map = std::collections::HashMap::new();
            for (names, kind) in [
                (
                    &[
                        "bearer",
                        "basic",
                        "negotiate",
                        "ntlm",
                        "oauth",
                        "sshrsa",
                        "sshdss",
                        "sshed25519",
                    ][..],
                    KeyKind::Scheme,
                ),
                (&["digest"][..], KeyKind::Digest),
                (
                    &[
                        "authorization",
                        "proxyauthorization",
                        "wwwauthenticate",
                        "proxyauthenticate",
                        "authenticationinfo",
                        "cookie",
                        "setcookie",
                    ][..],
                    KeyKind::Header,
                ),
                (
                    &[
                        "password",
                        "passwd",
                        "passphrase",
                        "pwd",
                        "pw",
                        "passcode",
                        "psk",
                        "securityanswer",
                        "secretanswer",
                        "passwordhint",
                        "recoverycode",
                        "backupcode",
                        "securitycode",
                    ][..],
                    KeyKind::Password,
                ),
                (
                    &[
                        "pin",
                        "otp",
                        "code",
                        "authcode",
                        "verificationcode",
                        "onetimecode",
                    ][..],
                    KeyKind::Code,
                ),
                (
                    &[
                        "secret",
                        "token",
                        "apikey",
                        "accesstoken",
                        "refreshtoken",
                        "idtoken",
                        "authtoken",
                        "sessiontoken",
                        "clientsecret",
                        "privatekey",
                        "secretkey",
                        "accesskey",
                        "xapikey",
                        "awssecretaccesskey",
                        "credential",
                        "credentials",
                        "session",
                        "sessionid",
                        "auth",
                        "signature",
                        "sig",
                        "response",
                        "key",
                        "csrf",
                        "csrftoken",
                        "sid",
                        "jwt",
                        "nonce",
                        "cnonce",
                        "nextnonce",
                        "rspauth",
                        "opaque",
                        "sshkey",
                        "signingkey",
                        "encryptionkey",
                        "masterkey",
                        "connectsid",
                        "phpsessid",
                        "authkey",
                        "sessionkey",
                        "passwordhash",
                        "passworddigest",
                        "passwordsalt",
                        "xsrf",
                        "xsrftoken",
                        "totp",
                        "jsessionid",
                        "user",
                        "clientid",
                        "privatekeyid",
                        "accesskeyid",
                        "mfa",
                        "twofactor",
                        "api",
                        "refresh",
                        "private",
                    ][..],
                    KeyKind::Single,
                ),
            ] {
                for name in names {
                    map.insert(*name, kind);
                }
            }
            map
        })
    };
    static EXACT_PAIRS: std::sync::OnceLock<Vec<bool>> = std::sync::OnceLock::new();
    let exact_pairs = EXACT_PAIRS.get_or_init(|| {
        let mut pairs = vec![false; 128 * 128];
        for name in exact_map.keys() {
            let bytes = name.as_bytes();
            pairs[bytes[0] as usize * 128 + bytes[bytes.len() - 1] as usize] = true;
        }
        pairs
    });
    // Longest exact name is 18 bytes; longer prefixes
    // (compound phrases run to the 128 bound) skip the
    // hash of the whole prefix.
    let exact = match (first_byte, last_byte) {
        (Some(first), Some(last))
            if normalized.len() <= 18
                && first < 128
                && last < 128
                && exact_pairs[first as usize * 128 + last as usize] =>
        {
            exact_map.get(normalized).copied()
        }
        _ => None,
    };
    if let Some(kind) = exact {
        // Explicit-only keys: `key=…`/`response=…` redact,
        // but implicit prose (`key findings`, `auth failed`,
        // `response received`) must survive.
        // `session`/`code`/`jwt`/`csrf`/`xsrf`/`totp` are
        // implicit too (`session hunter2secret`,
        // `code 123456`): status prose is kept by the
        // stopword/plain-desktop/digit gates, not by
        // refusing the implicit form. Identity keys
        // (`user`, `client_id`, `*_key_id`) are explicit
        // only, so `user alice` prose survives while
        // `user=alice` / `user: alice` redact.
        let explicit_only = matches!(
            normalized,
            "key"
                | "auth"
                | "response"
                | "sig"
                | "sid"
                | "authentication"
                | "user"
                | "clientid"
                | "privatekeyid"
                | "accesskeyid"
                | "api"
                | "refresh"
                | "private"
        );
        return Some(KeyClass {
            kind,
            compound: explicit_only,
            qualifier_ok: !explicit_only,
            plain_desktop: normalized == "session",
            identity: matches!(
                normalized,
                "user" | "clientid" | "privatekeyid" | "accesskeyid"
            ),
            path_weak: matches!(
                normalized,
                "key" | "auth" | "sid" | "code" | "api" | "refresh" | "private"
            ),
            qualifier_only: matches!(normalized, "api" | "refresh" | "private"),
        });
    }
    if normalized.ends_with("key")
        && normalized.len() > 3
        && !matches!(
            normalized,
            "monkey"
                | "hotkey"
                | "turnkey"
                | "donkey"
                | "turkey"
                | "hockey"
                | "jockey"
                | "lowkey"
                | "highkey"
        )
    {
        // Multi-word (`ssh key`) and camelCase single-word
        // (`vaultKey:`) compounds alike.
        return Some(KeyClass {
            kind: KeyKind::Single,
            compound: true,
            qualifier_ok: true,
            plain_desktop: false,
            identity: false,
            path_weak: false,
            qualifier_only: false,
        });
    }
    const SUFFIXES: &[(&str, KeyKind)] = &[
        ("authorization", KeyKind::Header),
        ("cookie", KeyKind::Header),
        ("passphrase", KeyKind::Password),
        ("password", KeyKind::Password),
        ("passwd", KeyKind::Password),
        ("passcode", KeyKind::Password),
        ("privatekey", KeyKind::Single),
        ("apikey", KeyKind::Single),
        ("credentials", KeyKind::Single),
        ("credential", KeyKind::Single),
        ("signature", KeyKind::Single),
        ("session", KeyKind::Single),
        ("secret", KeyKind::Single),
        ("token", KeyKind::Single),
        ("xsrf", KeyKind::Single),
        ("csrf", KeyKind::Single),
        ("totp", KeyKind::Single),
        ("auth", KeyKind::Single),
        ("psk", KeyKind::Password),
        ("pwd", KeyKind::Password),
        ("otp", KeyKind::Code),
        ("pin", KeyKind::Code),
        ("sid", KeyKind::Single),
    ];
    // Suffix compounds cap at suffix + 16 qualifier bytes
    // (longest suffix 13), and every suffix ends in one of
    // these triples: longer/other-ending prefixes cannot
    // classify here and skip the scan. (The unbounded
    // `key` compound above is already judged.)
    if normalized.len() > 29
        || !matches!(
            normalized
                .as_bytes()
                .get(normalized.len().saturating_sub(3)..),
            Some(
                b"ion"
                    | b"kie"
                    | b"ase"
                    | b"ord"
                    | b"swd"
                    | b"ode"
                    | b"key"
                    | b"als"
                    | b"ial"
                    | b"ure"
                    | b"ret"
                    | b"ken"
                    | b"srf"
                    | b"otp"
                    | b"uth"
                    | b"psk"
                    | b"pwd"
                    | b"pin"
                    | b"sid"
            )
        )
    {
        return None;
    }
    for (suffix, kind) in SUFFIXES {
        if normalized.len() > suffix.len()
            && normalized.len() <= suffix.len() + 16
            && normalized.ends_with(suffix)
        {
            const QUALIFIERS: &[&str] = &[
                "api",
                "access",
                "refresh",
                "id",
                "auth",
                "client",
                "private",
                "secret",
                "session",
                "one",
                "time",
                "verification",
                "x",
                "proxy",
                "set",
                "aws",
                "db",
                "database",
                "user",
                "admin",
                "account",
                "login",
                "password",
                "passwd",
                "passphrase",
                "token",
                "cookie",
                "authorization",
                "credential",
                "credentials",
                "key",
            ];
            let qualifier_ok = words.len() == 1
                || words.iter().all(|&(start, end)| {
                    end - start == 1
                        || QUALIFIERS
                            .iter()
                            .any(|q| q.len() == end - start && starts_with_norm(norm, start, q))
                });
            return Some(KeyClass {
                kind: *kind,
                compound: true,
                qualifier_ok,
                plain_desktop: false,
                identity: false,
                path_weak: *suffix == "sid",
                qualifier_only: false,
            });
        }
    }
    None
}

/// Words that make an implicit (separator-free) value a
/// status/UI phrase rather than a secret: `password entry`,
/// `PIN entry is not available`, `credential entry is
/// present`. Explicit `password=entry` still redacts.
fn is_stopword(word: &str) -> bool {
    static STOPWORDS: std::sync::OnceLock<std::collections::HashSet<&'static str>> =
        std::sync::OnceLock::new();
    STOPWORDS
        .get_or_init(|| {
            [
                "a",
                "an",
                "the",
                "is",
                "are",
                "was",
                "were",
                "be",
                "been",
                "for",
                "to",
                "of",
                "and",
                "or",
                "not",
                "no",
                "yes",
                "entry",
                "field",
                "required",
                "available",
                "unavailable",
                "authentication",
                "policy",
                "settings",
                "setting",
                "mode",
                "type",
                "kind",
                "method",
                "methods",
                "shown",
                "hidden",
                "visible",
                "empty",
                "entered",
                "ready",
                "please",
                "enter",
                "your",
                "only",
                "never",
                "always",
                "token",
                "credential",
                "credentials",
                "pin",
                "password",
                "secret",
                "key",
                "code",
                "attempt",
                "attempts",
                "before",
                "after",
                "unknown",
                "missing",
                "present",
                "absent",
                "none",
                "null",
                "true",
                "false",
                "enabled",
                "disabled",
                "protected",
                "protection",
                "security",
                "login",
                "sign",
                "reset",
                "change",
                "changed",
                "expired",
                "in",
                "on",
                "off",
                "with",
                "without",
                "will",
                "you",
                "session",
                "garden",
                "ring",
                "gnome",
                "education",
                "data",
                "rotation",
                "requirements",
                "manager",
                "backend",
                "requested",
                "locked",
                "bus",
            ]
            .into_iter()
            .collect()
        })
        .contains(word)
}

/// The alphanumeric word at `pos`, as `(start, end, word)`.
fn peek_word(norm: &[Norm], pos: usize) -> Option<(usize, usize, String)> {
    let mut end = pos;
    while end < norm.len() && norm[end].ch.is_alphanumeric() {
        end += 1;
    }
    if end == pos {
        return None;
    }
    Some((
        pos,
        end,
        norm[pos..end.min(pos + 32)].iter().map(|n| n.ch).collect(),
    ))
}

/// Does the token at `pos` look like a secret value (for
/// implicit key/value pairs, where a following name word
/// must not be eaten on suspicion alone)?
fn secret_ish_value(norm: &[Norm], pos: usize, kind: KeyKind) -> bool {
    let mut end = pos;
    while end < norm.len()
        && end - pos < 128
        && !matches!(
            norm[end].ch,
            ' ' | '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
        )
    {
        end += 1;
    }
    if end == pos {
        return false;
    }
    let token = &norm[pos..end];
    let len = token.len();
    let has_digit = token.iter().any(|n| n.ch.is_ascii_digit());
    let has_symbol = token.iter().any(|n| !n.ch.is_alphanumeric());
    match kind {
        KeyKind::Scheme | KeyKind::Digest => len >= 3,
        KeyKind::Code => len >= 3 && has_digit,
        KeyKind::Password | KeyKind::Header => len >= 4 || has_digit || has_symbol,
        KeyKind::Single => len >= 6 || (len >= 4 && (has_digit || has_symbol)),
    }
}

/// Letters-only tail on the line after a planted marker
/// in credential position (`token=[redacted]` then
/// `hunterletters` on the next line): credential position
/// plus a marker is
/// a strong signal, so a long non-stopword word fails
/// closed even across the newline. Short next-line prose
/// (`password=[redacted]\nWeekly`) survives.
fn crossed_newline_long_tail(norm: &[Norm], pos: usize, _kind: KeyKind) -> bool {
    // Invariant, not a shape table: a non-stopword word
    // of 7+ on the next line in credential position is
    // the value whatever follows it on the line
    // (`hunterl letters`, tab-terminated alike — tabs
    // fold to spaces in the norm view) and whatever the
    // key kind. Documented benign class: stopword lines
    // and short prose (`Weekly`, `Weekly report`, 6)
    // stand — a 6-letter secret on the line is the
    // documented conflict this boundary accepts.
    let Some((start, end, word)) = peek_word(norm, pos) else {
        return false;
    };
    if is_stopword(&word) || is_stopword_digit_word(&word) {
        return false;
    }
    end - start >= 7
}

fn skip_spaces(norm: &[Norm], mut pos: usize) -> usize {
    while pos < norm.len() && norm[pos].ch == ' ' {
        pos += 1;
    }
    pos
}

/// Skip spaces and newlines (after an explicit separator a
/// value may start on the next line; consumption itself
/// still stops at the following newline).
fn skip_blank(norm: &[Norm], mut pos: usize) -> usize {
    while pos < norm.len() && matches!(norm[pos].ch, ' ' | '\n') {
        pos += 1;
    }
    pos
}

/// End (past `>`) of a simple HTML/XML tag at `pos`
/// (`<code>`, `</b>`, `<br/>`), bounded so a stray `<`
/// in prose is never walked far. Quoted attribute values
/// are honoured: a `>` inside quotes
/// (`<code lang="x>y">SECRET</code>`) does not end the
/// tag early and strand the value.
fn html_tag_end(norm: &[Norm], pos: usize) -> Option<usize> {
    if norm.get(pos).map(|n| n.ch) != Some('<') {
        return None;
    }
    let mut j = pos + 1;
    if norm.get(j).map(|n| n.ch) == Some('/') {
        j += 1;
    }
    // Tag name must start with a letter (`<3`, `< 5` are
    // prose, not markup).
    if !norm.get(j).map(|n| n.ch.is_alphabetic()).unwrap_or(false) {
        return None;
    }
    let mut quote: Option<char> = None;
    while j < norm.len() && j - pos <= 256 {
        let ch = norm[j].ch;
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '>' => return Some(j + 1),
                // Multiline tags (`<code\nlang=…>`) are
                // still tags; a nested `<` is not.
                '<' => return None,
                // Only an attribute value quote (after `=`)
                // shields a `>`; a stray apostrophe does not.
                '"' | '\''
                    if norm[..j].iter().rev().find(|n| n.ch != ' ').map(|n| n.ch) == Some('=') =>
                {
                    quote = Some(ch)
                }
                _ => {}
            }
        }
        j += 1;
    }
    None
}

/// Closing-tag span (`</code>`) at or after `after`, as
/// `(close_start, close_end)`, plus whether the search
/// ran past its bound. The search is bounded: repeated
/// openers with no close (`<code>required` repeated)
/// must not rescan to EOF at every opener. Past the
/// bound the caller fails closed on the rest, so the
/// scan is never repeated over the same content; a
/// stopword wrapper longer than the bound arms as a
/// documented benign conflict.
fn wrapper_close(norm: &[Norm], after: usize) -> (Option<(usize, usize)>, bool) {
    let bound = (after + 4096).min(norm.len());
    let mut j = after;
    while j + 1 < bound {
        if norm[j].ch == '<' && norm[j + 1].ch == '/' {
            let mut end = j + 2;
            while end < bound && norm[end].ch != '>' && norm[end].ch != '<' {
                end += 1;
            }
            if end < bound && norm[end].ch == '>' {
                return (Some((j, end + 1)), false);
            }
            return (None, end >= bound && bound < norm.len());
        }
        j += 1;
    }
    (None, bound < norm.len())
}

/// Wrapper content in `start..end` is stopword prose
/// only (`<code>field</code>`, `<!-- required -->`):
/// the documented benign class. A stopword first word
/// with further material inside the wrapper
/// (`<code>field hunterletters</code>`) is not prose —
/// the wrapper must not shield its tail.
fn content_all_stopwords(norm: &[Norm], start: usize, end: usize) -> bool {
    let mut pos = start;
    let mut saw_word = false;
    while pos < end {
        if norm[pos].ch.is_alphanumeric() {
            let Some((_, word_end, word)) = peek_word(norm, pos) else {
                break;
            };
            // Count digits and single-char words are
            // structure material (`⟦1 field⟧`,
            // `<code>5</code>`, `~y~z` segment
            // spelling), like the tail judgement;
            // longer digit runs are PIN-shaped content.
            let count = word.chars().count() <= 1
                || (word.chars().all(|c| c.is_ascii_digit()) && word.len() < 4);
            if !count && word != "cdata" && !is_stopword(&word) && !is_stopword_digit_word(&word) {
                return false;
            }
            saw_word = true;
            pos = word_end.min(end);
        } else {
            pos += 1;
        }
    }
    saw_word
}

/// Any non-stopword word in `start..end` (count digits
/// under four are count material, not a tail). Wrapper/
/// YAML/comment material in credential position must not
/// shield a non-stopword tail behind stopword prose:
/// the invariant judges the whole material, not its
/// first word.
fn material_has_secret_word(norm: &[Norm], start: usize, end: usize) -> bool {
    let mut pos = start;
    while pos < end {
        if norm[pos].ch.is_alphanumeric() {
            let Some((_, word_end, word)) = peek_word(norm, pos) else {
                break;
            };
            let count = word.chars().all(|c| c.is_ascii_digit()) && word.len() < 4;
            if !count && !is_stopword(&word) && !is_stopword_digit_word(&word) {
                return true;
            }
            pos = word_end.min(end);
        } else {
            pos += 1;
        }
    }
    false
}

/// Non-stopword tail after a stopword wrapper, on the
/// same line (`<code>field</code> hunterletters`,
/// `<!-- required --> hunterletters`) or any following
/// line: a stopword or blank line does not shield the
/// secret line after it, exactly as YAML block lines
/// judge whole. Stopword-only tail prose stands; an
/// ordinary non-stopword following line arms
/// fail-closed as a documented benign conflict. The
/// whole tail scan is bounded, failing closed on the
/// rest past the bound: an unbounded same-line scan
/// re-run at every closed stopword wrapper
/// (`<code>field</code> required` repeated) is
/// quadratic, and past-bound consumption means the
/// scan is never repeated over the same material.
/// Returns the end of the last secret line to consume,
/// so an armed tail does not strand the line after it.
fn wrapper_tail_end(norm: &[Norm], after: usize) -> Option<usize> {
    let bound = (after + 4096).min(norm.len());
    let mut start = after;
    let mut last_secret_end = None;
    while start < bound {
        let mut end = start;
        while end < bound && norm[end].ch != '\n' {
            end += 1;
        }
        if material_has_secret_word(norm, start, end) {
            last_secret_end = Some(end);
        }
        if end >= bound {
            break;
        }
        start = end + 1;
    }
    if bound < norm.len() {
        // Material past the bound is unjudged tail in
        // credential position: fail closed on the rest
        // (documented conflict for long stopword prose
        // after a stopword wrapper).
        return Some(norm.len());
    }
    last_secret_end
}

/// Prose function words in a tail after a bare
/// quote/prose wrapper: a tail carrying one is a
/// sentence continuing (`use \`password\` as the
/// label`, `"field" is the label`), not credential
/// material shielded by stopword wrapper content.
/// Domain/structure stopwords (`required`, `field`,
/// `code`) do not make a sentence: `«field»
/// required hunterletters` arms like its markup
/// twin.
fn is_prose_tail_word(word: &str) -> bool {
    matches!(
        word,
        "a" | "an"
            | "the"
            | "is"
            | "are"
            | "was"
            | "were"
            | "be"
            | "been"
            | "for"
            | "to"
            | "of"
            | "and"
            | "or"
            | "not"
            | "no"
            | "yes"
            | "please"
            | "enter"
            | "your"
            | "in"
            | "on"
            | "off"
            | "with"
            | "without"
            | "will"
            | "you"
            | "as"
            | "by"
            | "at"
            | "from"
            | "into"
            | "over"
            | "under"
            | "about"
            | "than"
            | "then"
            | "there"
            | "here"
            | "this"
            | "that"
            | "it"
            | "its"
            | "we"
            | "they"
            | "he"
            | "she"
            | "my"
            | "our"
            | "their"
            | "his"
            | "her"
            | "me"
            | "him"
            | "them"
            | "us"
            | "i"
    )
}

/// Tail after a bare quote/prose stopword wrapper
/// (`«field» hunterletters`, `"field" required
/// hunterletters`): secret tail material arms
/// whole, following lines included, exactly as
/// the markup tail does — but a prose sentence
/// tail (`use \`password\` as the label`) stands,
/// and a prose line ends the tail judgement so
/// ordinary document text after the wrapper is
/// not consumed. Bounded like `wrapper_tail_end`,
/// failing closed past the bound when no prose
/// line has ended the judgement.
fn prose_wrapper_tail_end(norm: &[Norm], after: usize) -> Option<usize> {
    let bound = (after + 4096).min(norm.len());
    let mut start = after;
    let mut last_secret_end = None;
    while start < bound {
        let mut end = start;
        while end < bound && norm[end].ch != '\n' {
            end += 1;
        }
        let mut pos = start;
        let mut prose = false;
        while pos < end {
            if norm[pos].ch.is_alphanumeric() {
                let Some((_, word_end, word)) = peek_word(norm, pos) else {
                    break;
                };
                if is_prose_tail_word(&word) {
                    prose = true;
                    break;
                }
                pos = word_end.min(end);
            } else {
                pos += 1;
            }
        }
        if prose {
            return last_secret_end;
        }
        if material_has_secret_word(norm, start, end) {
            last_secret_end = Some(end);
        }
        if end >= bound {
            break;
        }
        start = end + 1;
    }
    if bound < norm.len() {
        return Some(norm.len());
    }
    last_secret_end
}

/// YAML block lines after the indicator line (whose
/// newline is at `line_end`): block-scalar content is
/// multi-line, so every following line judges, not
/// just the first. Returns the end of the last line
/// carrying a non-stopword word, so an armed block
/// line does not strand the secret line after it;
/// stopword-only block prose to EOF stands. Bounded
/// scan, failing closed on the rest past the bound;
/// ordinary prose lines after a stopword block arm as
/// a documented benign conflict.
fn yaml_block_tail_end(norm: &[Norm], line_end: usize) -> Option<usize> {
    if line_end >= norm.len() {
        return None;
    }
    let bound = (line_end + 4096).min(norm.len());
    let mut start = line_end + 1;
    let mut last_secret_end = None;
    while start < bound {
        let mut end = start;
        while end < bound && norm[end].ch != '\n' {
            end += 1;
        }
        if material_has_secret_word(norm, start, end) {
            last_secret_end = Some(end);
        }
        if end >= bound {
            break;
        }
        start = end + 1;
    }
    if bound < norm.len() {
        return Some(norm.len());
    }
    last_secret_end
}

/// Tag interior material (`<hunterletters>field`,
/// `<code title=hunterletters>`,
/// `<code hunterletters=field>`, `</hunterletters>`):
/// the opener/closer name, attribute names, values
/// and bare attribute words in credential position
/// all judge like wrapper content — wrapper-name
/// material must not shield itself by spelling the
/// wrapper. Only a stopword/placeholder name (`code`,
/// `redacted`), the `cdata` spelling, or a single-char
/// name (`<b>`, which cannot spell a secret) is
/// structure. Ordinary tag/attribute names (`span`,
/// `title=field`) arm fail-closed as a documented
/// benign conflict. Stopword material stands.
fn tag_material_secret(norm: &[Norm], start: usize, end: usize) -> bool {
    let mut pos = start;
    let mut first = true;
    while pos < end {
        if norm[pos].ch.is_alphanumeric() {
            let Some((_, word_end, word)) = peek_word(norm, pos) else {
                break;
            };
            let is_name = first;
            first = false;
            let name_structure = is_name
                && (word.len() <= 1 || matches!(word.as_str(), "redacted" | "hidden" | "masked"));
            if !name_structure
                && word != "cdata"
                && !is_stopword(&word)
                && !is_stopword_digit_word(&word)
            {
                return true;
            }
            pos = word_end.min(end);
        } else {
            pos += 1;
        }
    }
    false
}

/// Stopword-content tag wrapper verdict: `Some(None)`
/// stands only when tag attributes, content and the
/// same-line tail are all stopword prose. Attribute
/// material or a non-stopword tail arms whole
/// (`<code title=hunterletters>field</code>`,
/// `<code>field</code> hunterletters`). `None` means
/// the content itself is the value (caller span).
fn stopword_tag_wrapper(
    norm: &[Norm],
    tag_start: usize,
    tag_end: usize,
    content_start: usize,
    close_start: usize,
    close_end: usize,
) -> Option<Option<(usize, usize, usize)>> {
    if !content_all_stopwords(norm, content_start, close_start) {
        return None;
    }
    // Opener and closer name/attribute material alike
    // (`<hunterletters>field</hunterletters>`,
    // `<code>field</hunterletters>`,
    // `<code>field</code hunterletters=field>`): the
    // replaced span covers the whole wrapper so no
    // name material stands outside it.
    if tag_material_secret(norm, tag_start, tag_end)
        || tag_material_secret(norm, close_start, close_end)
    {
        return Some(Some((tag_start, close_end, close_end)));
    }
    if let Some(tail_end) = wrapper_tail_end(norm, close_end) {
        return Some(Some((content_start, tail_end, tail_end)));
    }
    Some(None)
}

/// Bracket wrapper-name material verdict: `end` is the
/// close-bracket index when `close_found`, else the
/// EOF/bound index where the unclosed name
/// material ends. `over_bound` means the name ran past
/// the judging bound with no close bracket: material
/// past the bound is unjudged, so the caller fails
/// closed on the rest instead of the judgement
/// expiring. `prose_joiner` (opener only) means a
/// space/comma joiner spelled the name, the
/// parenthetical/list prose shape.
/// `leading_joiner` / `structure_word` mark the
/// wrapper spellings a prose joiner cannot shield:
/// `[.hunterletters]`, `[ hunterletters]` and
/// `[code hunterletters]` judge whole, where
/// `(Partially covered)` prose stands.
struct BracketName {
    end: usize,
    secret: bool,
    close_found: bool,
    over_bound: bool,
    prose_joiner: bool,
    leading_joiner: bool,
    structure_word: bool,
    joined: bool,
}

/// Judge bracket wrapper-name material whole: every
/// word between the bracket and its close is material,
/// whatever joiner or encoding spells it
/// (`[/code.hunterletters]`, `[/code hunterletters]`,
/// `[/hunterletters/code]`, `[/code%20hunterletters]`
/// — encoded joiners decode in the norm view). A
/// finite joiner set (`-`/`_` only) let the secret
/// stand one joiner over, and a 256-char name bound
/// expired the judgement on a long name; the scan is
/// now bounded at 4096 with fail-closed consumption
/// past it, like the wrapper tail scans. Only
/// stopword/placeholder/single-char/count name words
/// are structure; ordinary name words arm fail-closed
/// as a documented benign conflict. Joiner position
/// does not expire the judgement either: a leading
/// joiner (`[.hunterletters]`, `[--hunterletters]`,
/// `[ hunterletters]`) and a structure wrapper word
/// joined by space/comma (`[code hunterletters]`,
/// `[hunterletters code]`)
/// are wrapper spellings, while stopword-only name
/// material (`(--demo)`, `[.code field]`) and
/// ordinary parenthetical prose with no stopword
/// wrapper word (`(Partially covered)`) stand.
/// First-word category does not expire the judgement
/// in markup position either: a count, single-char,
/// short or past-bound first word joined to secret
/// name material (`[1 hunterletters]`,
/// `[x hunterletters]`, `[ab hunterletters]`, a long
/// first word) is a wrapper spelling in square/brace
/// (and angle) brackets, where count prose in
/// parentheses (`(5 items)`, `(User 1-2)`,
/// `(os error 13)`) is the documented prose class.
/// A newline is joiner material like any other
/// (`[.\nhunterletters]`): the name scan crosses it
/// within the bound instead of expiring at the line
/// end, and a closing-glyph leading joiner
/// (`[)hunterletters]`, `[}hunterletters]`) judges
/// like an opener-glyph one — joiner judgement is
/// category-generative over bracket glyphs, not a
/// pinned set. `markup` marks square/brace/angle
/// position; parentheses keep the prose class.
fn bracket_name_material(
    norm: &[Norm],
    start: usize,
    close: char,
    closer: bool,
    markup: bool,
) -> Option<BracketName> {
    // Empty name material (`[]`, `[/]`) carries no
    // secret word and stands by the secret verdict
    // below; a leading joiner before a word — the
    // close glyph itself included (`()hunterletters)`,
    // `[]hunterletters]`) — is judged like any other
    // joiner position, so the scan does not bail on
    // the first glyph.
    if norm.get(start).is_none() {
        return None;
    }
    let leading_joiner = !norm[start].ch.is_alphanumeric();
    let bound = (start + 4096).min(norm.len());
    let mut end = start;
    let mut secret = false;
    let mut prose_joiner = false;
    let mut saw_joiner = false;
    let mut saw_word = false;
    let mut structure_word = false;
    let mut first_digit_letter = false;
    let mut first_single_letter = false;
    while end < bound {
        let ch = norm[end].ch;
        // A close glyph before any name word is leading
        // joiner material (`()hunterletters)`), not the
        // delimiter; the delimiter closes name material
        // that carries a word.
        if ch == close && saw_word {
            return Some(BracketName {
                end,
                secret,
                close_found: true,
                over_bound: false,
                prose_joiner,
                leading_joiner,
                structure_word,
                joined: saw_joiner,
            });
        }
        if !closer && matches!(ch, ':' | '=') && saw_word && !(secret && saw_joiner) {
            // Assignment material inside brackets
            // (`(y:a123)`, `[theme=dark]`,
            // `(session: GNOME)`) is judged by the
            // inner assignment, not as a wrapper name;
            // a closer spelling
            // (`[/hunterletters=code]`) is markup
            // whatever joiner it uses. A leading
            // assignment joiner (`[:hunterletters]`)
            // and joined secret name material before
            // the assignment (`[code hunterletters=x]`)
            // are wrapper name material, not an
            // assignment key.
            return None;
        }
        if ch.is_alphanumeric() {
            let (_, word_end, word) = peek_word(norm, end)?;
            let count = word.chars().all(|c| c.is_ascii_digit()) && word_end - end < 4;
            // `demo` is the pinned flag-name class
            // (`Sample data (--demo): …`): stopword-only
            // name material stands.
            let structure = is_stopword(&word)
                || is_stopword_digit_word(&word)
                || matches!(word.as_str(), "redacted" | "hidden" | "masked" | "demo");
            // A structure word anywhere in the name
            // material (`[code hunterletters]`,
            // `[hunterletters code]`) makes the joined
            // spelling a wrapper, not prose. Count and
            // single-char words are list material, not
            // wrapper words: `(os error 13)`,
            // `(User 1-2)` and `(5 items)` stand.
            structure_word |= structure;
            // A digit-first word is status material
            // (`[31mred` ANSI, `\u{1b}[31mb`), not a
            // secret name word by itself; a secret
            // word after it still arms closed name
            // material, and count/short/long first
            // words joined to secret material arm
            // above. Digit-only runs past count length
            // stay PIN-shaped secret material.
            let digit_letter = word
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
                && word.chars().any(|c| c.is_alphabetic());
            if !saw_word {
                first_digit_letter = digit_letter;
                first_single_letter =
                    word.chars().count() == 1 && word.chars().all(|c| c.is_alphabetic());
            }
            saw_word = true;
            if word.chars().count() > 1 && !count && !structure && !digit_letter {
                secret = true;
            }
            end = word_end;
        } else {
            // Any non-alphanumeric joiner joins name
            // material; space/comma joiners in an opener
            // are the parenthetical/list prose shape,
            // judged only when a closing wrapper (or
            // glued content) makes it a wrapper spelling.
            // In a closer (`[/code hunterletters]`) the
            // spelling is markup whatever joiner it uses.
            saw_joiner = true;
            if matches!(ch, ' ' | ',') {
                prose_joiner = true;
            }
            end += 1;
        }
    }
    if end >= bound && bound < norm.len() {
        // No close bracket within the bound: the name
        // material past it is unjudged credential-
        // position material, fail closed on the rest.
        return Some(BracketName {
            end,
            // Secret seen within the bound; callers arm
            // on `over_bound` itself (unjudged material
            // past it), except opener prose below.
            secret,
            close_found: false,
            over_bound: true,
            prose_joiner,
            leading_joiner,
            structure_word,
            joined: saw_joiner,
        });
    }
    // Unclosed name material at EOF: a secret
    // name word arms its own span (`[/hunterletters`,
    // `[code.hunterletters`, `[.hunterletters`,
    // `[code hunterletters`, `[1 hunterletters`);
    // stopword material and parenthetical opener
    // prose (`(Partially covered`) stand. Markup
    // position arms whatever first word or joiner
    // spelled the name, except an unclosed
    // digit-first status spelling (`[31mred crabby
    // recovery=1` ANSI material plus prose) or a
    // single-letter segment spelling (`[y alice:bb`),
    // which are the documented status/segment
    // classes; closed spellings judge whole above.
    if secret
        && (closer
            || (markup && !first_digit_letter && !first_single_letter)
            || leading_joiner
            || structure_word
            || (saw_joiner && !prose_joiner))
    {
        return Some(BracketName {
            end,
            secret,
            close_found: false,
            over_bound: false,
            prose_joiner,
            leading_joiner,
            structure_word,
            joined: saw_joiner,
        });
    }
    None
}

/// Bracket-spelled wrapper (`[code]hunterletters[/code]`,
/// `(code)hunterletters(/code)`): wrapper material in
/// credential position whatever brackets spell it.
/// `Some(None)` is stopword content + stopword tail
/// prose; content/tail material arms whole. A plain
/// bracketed list (`[a, b]`) is not a wrapper: the
/// opener must be a single word in brackets with
/// content after it.
fn bracket_wrapper_span(norm: &[Norm], pos: usize) -> Option<Option<(usize, usize, usize)>> {
    bracket_wrapper_span_inner(norm, pos, false)
}

fn bracket_wrapper_span_inner(
    norm: &[Norm],
    pos: usize,
    require_close: bool,
) -> Option<Option<(usize, usize, usize)>> {
    let (open, close) = match norm.get(pos).map(|n| n.ch) {
        Some('[') => ('[', ']'),
        Some('(') => ('(', ')'),
        Some('{') => ('{', '}'),
        _ => return None,
    };
    // Wrapper-name material judges like attribute-name
    // material (`[hunterletters]field[/hunterletters]`,
    // joined `[field-hunterletters]…`,
    // `[code.hunterletters]…`): only stopword name
    // words (`[code]`, `[field]`) are structure.
    // Ordinary wrapper names arm fail-closed as a
    // documented benign conflict. A single-char bracket
    // name word is list/plural material (`point(s)`),
    // not a wrapper spelling: it cannot spell a secret,
    // and secret content still arms whole. Name
    // material is every word up to the close bracket,
    // whatever joiner spells it, bounded with
    // fail-closed consumption past the bound so a name
    // flood is not rescanned whole at every opener.
    let markup = open != '(';
    let name = bracket_name_material(norm, pos + 1, close, false, markup)?;
    if name.over_bound {
        // Long parenthetical prose with no close
        // bracket in the budget stands; a markup
        // spelling past the budget (square/brace name
        // material whatever first word spelled it, a
        // joined name, leading joiner, or structure
        // wrapper word) fails closed on the rest
        // instead of the judgement expiring at the
        // bound — a past-bound first word must not
        // shield the secret material after it.
        if !markup && name.prose_joiner && !name.leading_joiner && !name.structure_word {
            return None;
        }
        return Some(Some((pos, norm.len(), norm.len())));
    }
    if !name.close_found {
        // Unclosed secret name material arms its span.
        return Some(Some((pos, name.end, name.end)));
    }
    let name_secret = name.secret;
    // A leading/structure-word/joined secret name,
    // and a bare secret name in markup brackets, is
    // a wrapper spelling, not a bare label word; a
    // merely joined parenthetical label
    // (`(UDP-Out)`, `label(Photos)`) and a single
    // markup label word glued to its label
    // (`note[Photos]`) with no content stand, where
    // a bare markup name (`[config.json]`,
    // `[hunterletters]`) arms fail-closed as a
    // documented benign conflict.
    let glued_label = pos > 0 && norm[pos - 1].ch.is_alphanumeric();
    let wrapper_name =
        name.leading_joiner || name.structure_word || (markup && (name.joined || !glued_label));
    let content_start = name.end + 1;
    if content_start >= norm.len() || norm[content_start].ch == '\n' {
        // A bare bracketed label with no wrapper
        // content stands (`label(Photos)`,
        // `Core Networking - DNS (UDP-Out)`); in
        // credential position the bracketed-list arm
        // consumes the bracket content whole. A
        // wrapper-spelling secret name
        // (`[.hunterletters]`, `[code hunterletters]`)
        // arms its span even with no
        // content or tail after it, and a secret tail
        // line is consumed whole.
        if name_secret && wrapper_name {
            let end = wrapper_tail_end(norm, content_start).unwrap_or(content_start);
            return Some(Some((pos, end, end)));
        }
        return None;
    }
    // Closing bracket wrapper `[/code]` on the same
    // line, bounded in aggregate: nested openers
    // (`[code]` repeated, then `field`, then `[/code]`
    // repeated) must not each re-judge the content and
    // tail the outer judgement already covered. The
    // close search, content judgement and tail scan
    // share the 4096 budget; past it the first
    // judgement fails closed on the rest, so the scan
    // is never repeated over the same material. A
    // stopword wrapper longer than the budget arms as
    // a documented benign conflict.
    let bound = (content_start + 4096).min(norm.len());
    let mut j = content_start;
    let mut close_span = None;
    let mut close_name_secret = false;
    while j < bound && norm[j].ch != '\n' {
        if j + 1 < bound && norm[j].ch == open && norm[j + 1].ch == '/' {
            // Closing name material judges whole
            // whatever joiner spells it
            // (`[code]field[/hunterletters]`,
            // `(code)field(/hunterletters)`,
            // `[/code.hunterletters]`): any closing
            // name is accepted as the close, and secret
            // name material arms whole below.
            if let Some(close_name) = bracket_name_material(norm, j + 2, close, true, markup) {
                close_name_secret = close_name.secret || close_name.over_bound;
                close_span = Some((
                    j,
                    if close_name.over_bound {
                        norm.len()
                    } else if close_name.close_found {
                        close_name.end + 1
                    } else {
                        close_name.end
                    },
                ));
                break;
            }
        }
        j += 1;
    }
    if close_span.is_none()
        && name.prose_joiner
        && (!markup || !name_secret)
        && !(name_secret
            && (name.leading_joiner
                || name.structure_word
                || norm[content_start].ch.is_alphanumeric()))
    {
        // Parenthetical prose with no closing wrapper
        // in the budget (`(Partially covered) ·
        // SAMPLE DATA`, `(5 items)` repeated) and
        // stopword/single-char list material
        // (`[a, b] required`) are not wrapper
        // spellings and do not fail closed on the
        // bound; in credential position the
        // bracketed-list arm still consumes the
        // bracket content whole. Secret name material
        // in markup brackets is a wrapper whatever
        // first word spelled it (`[1 hunterletters]
        // required`, `[x hunterletters] required`, a
        // long first word), as are a secret prose name
        // glued to content (`[code hunterletters]field`),
        // a leading joiner (`[ hunterletters] required`)
        // and a structure wrapper word plus secret name
        // material (`[code hunterletters] required`).
        // The close search itself is a bounded char
        // scan, so repeated prose openers stay linear.
        return None;
    }
    if close_span.is_none() && j >= bound && bound < norm.len() {
        return Some(Some((pos, norm.len(), norm.len())));
    }
    if require_close && close_span.is_none() && !name_secret {
        return None;
    }
    let (content_end, after) = match close_span {
        Some((close_start, close_end)) => (close_start, close_end),
        None => {
            let mut end = content_start;
            while end < norm.len() && norm[end].ch != '\n' {
                end += 1;
            }
            (end, end)
        }
    };
    if content_end == content_start {
        // Empty wrapper: secret name material still arms
        // (`[hunterletters][/hunterletters]`), and a
        // non-stopword tail after it consumes whole.
        if name_secret || close_name_secret {
            let end = wrapper_tail_end(norm, after).unwrap_or(after);
            return Some(Some((pos, end, end)));
        }
        return None;
    }
    if content_all_stopwords(norm, content_start, content_end) {
        if let Some(tail_end) = wrapper_tail_end(norm, after) {
            return Some(Some((pos, tail_end, tail_end)));
        }
        if name_secret || close_name_secret {
            return Some(Some((pos, after, after)));
        }
        return Some(None);
    }
    // Secret closing-name material stands outside a
    // content-only span: cover the whole wrapper. A
    // non-stopword tail after an armed wrapper is
    // credential-position material like the tail
    // after a stopword wrapper: consume it whole
    // instead of stranding it bare.
    if let Some(tail_end) = wrapper_tail_end(norm, after) {
        return Some(Some((pos, tail_end, tail_end)));
    }
    if close_name_secret {
        return Some(Some((pos, after, after)));
    }
    Some(Some((pos, content_end, after)))
}

/// Symbol wrapper span (`⟦hunter secret⟧`) at `pos`
/// in credential position: a marker-glyph opener
/// with a wrapper-glyph closer and word content
/// between, judged like bracket and angle wrapper
/// material with no glyph carveout:
/// leading-joiner, closing-glyph-joiner, count/short/
/// long first-word and newline-joined content
/// (`⟦.hunterletters⟧`, `⟦)hunterletters⟧`,
/// `⟦1 hunterletters⟧`, `⟦.\nhunterletters⟧`) arms
/// whole, and a non-stopword tail after an armed
/// wrapper consumes whole. Stopword-only content is
/// prose. No closer, no wrapper. Quoted/structural
/// value spellings in credential position keep
/// their own value judgement, so this entry stays
/// marker-glyph only; bare entry below judges
/// every wrapper glyph category.
fn symbol_wrapper_span(norm: &[Norm], pos: usize) -> Option<Option<(usize, usize, usize)>> {
    symbol_wrapper_span_inner(norm, pos, false, true, false)
}

/// Bare wrapper span at `pos`: every wrapper glyph
/// category judges the same material — quote
/// (`«code hunterletters»`, `“code hunterletters”`,
/// `‘.hunterletters’`, `»code hunterletters«`),
/// structural (`` `code hunterletters` ``,
/// `|code hunterletters|`, `/code hunterletters/`,
/// `\code hunterletters\`), bracket and symbol
/// spellings alike, first-word and leading-joiner
/// twins inside them included. Mirrored bracket
/// glyphs are markup and arm their tail whole;
/// quote/prose glyphs are the documented prose
/// tier: secret content with a stopword/EOF tail
/// is a wrapper spelling and arms, secret content
/// with an ordinary tail is quoted prose
/// (`«results» sample`) and stands for the tail
/// to judge on its own shape, and stopword
/// content does not shield a secret tail.
fn generic_wrapper_span(norm: &[Norm], pos: usize) -> Option<Option<(usize, usize, usize)>> {
    symbol_wrapper_span_inner(
        norm,
        pos,
        !is_symbol_wrapper_glyph(norm[pos].ch),
        false,
        true,
    )
}

/// First judged tail word after a wrapper closer:
/// `Some(true)` ordinary/secret material,
/// `Some(false)` stopword material, `None` no
/// judged word in the bound (EOF/glyph flood —
/// fail closed like a stopword tail). Count and
/// single-char words are structure material and
/// do not decide the tail while a judged word
/// follows; a tail of only count/single-char
/// material (`% hello %H`) is segment material,
/// not EOF. The immediate tail
/// word decides, not secret material further
/// out: a repeated wrapper spelling
/// (`«code hunterletters» required` repeated)
/// must arm at every repeat, not stand as prose
/// because the next repeat carries a secret
/// word, and a stopword tail arms the content
/// whatever follows it.
fn tail_first_word_secret(norm: &[Norm], after: usize) -> Option<bool> {
    let bound = (after + 4096).min(norm.len());
    let mut pos = after;
    let mut saw_structure_word = false;
    while pos < bound {
        if norm[pos].ch.is_alphanumeric() {
            let (_, word_end, word) = peek_word(norm, pos)?;
            let count = word.chars().all(|c| c.is_ascii_digit()) && word.len() < 4;
            if !count && word.chars().count() > 1 {
                return Some(!is_stopword(&word) && !is_stopword_digit_word(&word));
            }
            saw_structure_word = true;
            pos = word_end.min(bound);
        } else {
            pos += 1;
        }
    }
    if saw_structure_word && bound >= norm.len() {
        return Some(true);
    }
    None
}

fn symbol_wrapper_span_inner(
    norm: &[Norm],
    pos: usize,
    bare_prose: bool,
    marker_only: bool,
    bare: bool,
) -> Option<Option<(usize, usize, usize)>> {
    let opener = norm.get(pos).map(|n| n.ch)?;
    if !is_wrapper_glyph(opener) || (marker_only && !is_marker_glyph(opener)) {
        return None;
    }
    // Spaced opener (`★ code hunterletters ★
    // required`, `$ code … $`, `) code … )`):
    // every glyph category judges spaced content
    // like glued content, but a spaced
    // sentence/badge/dash glyph needs credential
    // evidence in the content or a stopword tail
    // before it arms, so spaced prose
    // (`Hello . World . sample`, `★ menu today`,
    // `a + b sample`) stands.
    let spaced_opener = matches!(norm.get(pos + 1).map(|n| n.ch), Some(' ') | Some('\n'));
    // A single glued ASCII hyphen is a dash wrapper
    // spelling and judges like its en/em-dash twins
    // (`-code hunterletters required` arms); a double
    // or spaced hyphen is flag/list material
    // (`--config`, `- hello world sample`), judged by
    // the key path / list prose class instead — the
    // documented boundary, flagged in the PR.
    let flag_dash =
        opener == '-' && (spaced_opener || norm.get(pos + 1).map(|n| n.ch) == Some('-'));
    // Bounded in aggregate like the bracket wrapper:
    // nested symbol openers must not each rescan to
    // the closer. Past the bound fail closed on the
    // rest so the scan is not repeated; a stopword
    // symbol wrapper longer than the bound arms as a
    // documented benign conflict. Content stats are
    // tracked incrementally as words pass, so a
    // closer candidate never rescans the content:
    // repeated/nested/unclosed wrapper floods stay
    // linear in the bound.
    let bound = (pos + 4096).min(norm.len());
    let mut j = pos + 1;
    let mut saw_word = false;
    let mut all_stopwords = true;
    let mut has_stopword_word = false;
    let mut structure = false;
    let mut credential_structure = false;
    let mut secret = false;
    let mut long_word = false;
    let mut first_count = false;
    let mut leading_joiner = false;
    let mut weak_seen = false;
    while j < bound {
        let ch = norm[j].ch;
        if ch.is_alphanumeric() {
            let Some((_, word_end, word)) = peek_word(norm, j) else {
                break;
            };
            let len = word_end - j;
            let count = norm[j..word_end].iter().all(|n| n.ch.is_ascii_digit()) && len < 4;
            if !saw_word {
                // A count first word is wrapper-name
                // material (`«1 hunterletters
                // sample`); a single letter is segment
                // material (`host »a menu` stands like
                // `host +a menu`).
                first_count = count;
            }
            saw_word = true;
            if !(len <= 1
                || count
                || word == "cdata"
                || is_stopword(&word)
                || is_stopword_digit_word(&word))
            {
                all_stopwords = false;
            }
            if is_stopword(&word) || is_stopword_digit_word(&word) {
                has_stopword_word = true;
            }
            if is_stopword(&word) && !is_prose_tail_word(&word) {
                structure = true;
                // Credential structure words arm
                // behind any opener glyph
                // (`★code hunterletters required`);
                // ordinary structure words behind a
                // badge/segment opener are decorated
                // prose (`★data ZZSECRETZZ`,
                // `host +a menu`).
                credential_structure |= matches!(
                    word.as_str(),
                    "code"
                        | "field"
                        | "required"
                        | "password"
                        | "token"
                        | "secret"
                        | "key"
                        | "credential"
                        | "credentials"
                        | "pin"
                        | "session"
                        | "login"
                        | "authentication"
                        | "unknown"
                        | "missing"
                        | "hidden"
                        | "entered"
                        | "reset"
                        | "security"
                );
            } else if !count && len > 1 {
                secret = true;
                // A past-bound first word must not
                // shield the secret after it: a long
                // opaque word is credential material,
                // not prose.
                long_word |= len >= 64;
            }
            j = word_end.min(bound);
            continue;
        }
        if !saw_word
            && ch != opener
            && !matches!(ch, ' ' | '\n' | '=' | ':' | '@')
            && !(matches!(opener, '/' | '\\') && ch == '.')
        {
            // A repeated opener glyph is a marker/flag
            // run (`--config`, `**hello`), not a
            // leading joiner, an assignment/mention
            // glyph is label material (`🔑=menu`,
            // `'@SUM(A1)'`), and a dot after a path
            // separator is filename material
            // (`/.snapshots store`); a different
            // joiner glyph before the first word
            // (`«.hunterletters`, `★.hunterletters`)
            // is wrapper-name material.
            leading_joiner = true;
        }
        if saw_word && is_wrapper_closer(opener, ch) {
            // A dash run before the next flag word is
            // flag material, not a closer
            // (`--password=… --token [redacted] …`
            // judges by the key path).
            if opener == '-'
                && ch == '-'
                && ((norm.get(j + 1).map(|n| n.ch) == Some('-')
                    && norm
                        .get(j + 2)
                        .map(|n| n.ch.is_alphanumeric())
                        .unwrap_or(false))
                    || (j > pos
                        && norm[j - 1].ch == '-'
                        && norm
                            .get(j + 1)
                            .map(|n| n.ch.is_alphanumeric())
                            .unwrap_or(false)))
            {
                weak_seen = true;
                j += 1;
                continue;
            }
            let strong = is_strong_wrapper_closer(opener, ch);
            // Credential evidence in the content so
            // far: a structure word, leading joiner,
            // count/single-char first word or long
            // opaque word joined to a secret word.
            // Behind a spaced sentence/badge opener
            // the joiner/count shapes alone are
            // prose (`a + b sample`), so they need a
            // quote/structural opener to count.
            let evidence = secret
                && ((structure && (credential_structure || is_spaced_wrapper_glyph(opener)))
                    || long_word
                    || ((leading_joiner || first_count) && is_spaced_wrapper_glyph(opener)));
            if all_stopwords {
                // A stopword ASCII-quoted wrapper
                // before an assignment separator is a
                // quoted key or label
                // (`"password": hunterletters`,
                // `` `code`: hunterletters ``), not a
                // wrapper shielding its tail: fall
                // through so the key judgement arms
                // the value. Other wrapper spellings
                // (`«password»: hunterletters`,
                // `|password|: hunterletters`) arm
                // their secret tail whole below, as
                // does a secret tail with no assignment
                // (`"field" hunterletters`).
                let tail = skip_spaces(norm, j + 1);
                if matches!(opener, '"' | '\'' | '`')
                    && matches!(norm.get(tail).map(|n| n.ch), Some(':') | Some('='))
                {
                    return None;
                }
                // Stopword content does not shield a
                // non-stopword tail after the wrapper.
                // A bare prose segment spelling with
                // only count/single-char content
                // (`~127.0.0.1:8080 paris`, `~y ~y
                // hunterx`, `|1| hunterletters`) is
                // label material judged by its tail
                // shape, not a wrapper.
                let tail_end = if bare_prose {
                    prose_wrapper_tail_end(norm, j + 1)
                } else {
                    wrapper_tail_end(norm, j + 1)
                };
                if let Some(tail_end) = tail_end {
                    if bare_prose && !has_stopword_word {
                        if strong {
                            return None;
                        }
                        weak_seen = true;
                        j += 1;
                        continue;
                    }
                    return Some(Some((pos, tail_end, tail_end)));
                }
                return Some(None);
            }
            // A slash/backslash spelling with
            // single-token content glued to its tail
            // is a path segment (`/mnt/data`,
            // `\mnt\data`, `//mnt/data`,
            // `https://example.com/password-reset`),
            // not a wrapper: the closer is the next
            // path separator, whatever word follows
            // it. Spaced content (`/code
            // hunterletters/data`) is no path and
            // judges whole below.
            if matches!(opener, '/' | '\\')
                && norm
                    .get(j + 1)
                    .map(|n| n.ch.is_alphanumeric())
                    .unwrap_or(false)
                && !norm[pos..j].iter().any(|n| matches!(n.ch, ' ' | '\n'))
            {
                if strong {
                    return None;
                }
                weak_seen = true;
                j += 1;
                continue;
            }
            if bare_prose {
                // Bare prose wrapper content with an
                // ordinary tail (`~yyy~zzz alice:bb`,
                // `«results» sample`, `"hello world"
                // sample`) is quoted/label prose; the
                // tail judges on its own shape. A
                // stopword/EOF tail
                // (`*hunterletters* required`,
                // `«code hunterletters» required`) is
                // a wrapper spelling and arms whole.
                // A weak closer glyph inside the
                // content (`«hello★world» sample`)
                // may be joiner material, so a prose
                // verdict there continues the scan to
                // a strong closer instead of expiring
                // the judgement.
                if tail_first_word_secret(norm, j + 1) == Some(true) {
                    if strong {
                        return None;
                    }
                    weak_seen = true;
                    j += 1;
                    continue;
                }
                // A dash opener closed only by a weak
                // mixed glyph is flag material
                // (`--password=… --token [redacted]
                // …`), judged by the key path; the
                // paired dash closer arms.
                if flag_dash && !strong {
                    weak_seen = true;
                    j += 1;
                    continue;
                }
                // A sentence/badge/marker opener
                // closed only by a weak mixed glyph
                // with no credential evidence is
                // prose (`— Linux · readiness 42%
                // (ready)`, `--pct %`, `--host %H`),
                // not a wrapper spelling; the paired
                // same-glyph closer
                // (`— code hunterletters — required`),
                // credential evidence
                // (`★ code hunterletters ● required`)
                // and quote/structural openers arm.
                if !evidence && !strong && !is_spaced_wrapper_glyph(opener) {
                    weak_seen = true;
                    j += 1;
                    continue;
                }
                // Parenthetical/formula material inside
                // a quoted wrapper (`'@SUM(A1)'`) is
                // prose: a weak glyph inside the
                // content with no credential evidence
                // and no judged tail word does not
                // turn the closing quote into a
                // wrapper spelling at EOF.
                if weak_seen
                    && tail_first_word_secret(norm, j + 1).is_none()
                    && !structure
                    && !long_word
                    && !first_count
                {
                    if strong {
                        return None;
                    }
                    weak_seen = true;
                    j += 1;
                    continue;
                }
                return Some(Some((pos, j + 1, j + 1)));
            }
            // Markup/credential wrapper: a spaced
            // bare opener with no credential
            // evidence and an ordinary tail is
            // spaced prose (`⟦ hello world ⟧
            // sample`), not markup; a stopword/EOF
            // tail or credential evidence arms like
            // the glued spelling. A non-stopword
            // tail after a mirrored symbol wrapper
            // consumes whole; an ASCII marker
            // segment spelling (`~alice~bb`) covers
            // its content only, and the tail judges
            // on its own shape.
            if bare
                && spaced_opener
                && !evidence
                && tail_first_word_secret(norm, j + 1) == Some(true)
            {
                if strong {
                    return None;
                }
                weak_seen = true;
                j += 1;
                continue;
            }
            let end = if is_symbol_wrapper_glyph(opener) {
                wrapper_tail_end(norm, j + 1).unwrap_or(j + 1)
            } else {
                j + 1
            };
            return Some(Some((pos, end, end)));
        }
        j += 1;
    }
    if saw_word {
        let evidence = secret
            && ((structure && (credential_structure || is_spaced_wrapper_glyph(opener)))
                || long_word
                || ((leading_joiner || first_count) && is_spaced_wrapper_glyph(opener)));
        if bound < norm.len() {
            // Past-bound unclosed wrapper material
            // fails closed instead of expiring —
            // except bare prose/badge material with
            // no credential evidence inside the
            // bound: a badge or quote opener in a
            // long ordinary document
            // (`★colleague menu [redacted] menu …`
            // repeated, unclosed quoted prose) is
            // prose, not a wrapper spelling, and
            // arming the rest of the document is
            // the benign conflict the prose tier
            // exists to avoid. Credential evidence
            // inside the bound (`«code
            // hunterletters …`, `«.hunterletters
            // …`, `«1 hunterletters …`) fails
            // closed whole, like markup material.
            if bare_prose && (!evidence || flag_dash) {
                return None;
            }
            return Some(Some((pos, norm.len(), norm.len())));
        }
        // Short unclosed wrapper: an opener with
        // credential material and no closer fails
        // closed at any length, in every glyph
        // spelling (`«code hunterletters
        // required`, `` `code hunterletters
        // required ``, `|code hunterletters
        // required`, `«hunterletters required`),
        // like the unclosed bracket twins.
        // Unclosed benign prose with no credential
        // evidence (`«hello world sample`,
        // `★menu today`) stands, and stopword-only
        // material stands. A glued markup opener
        // arms its secret content whole like the
        // closed spelling (`⟦hello world
        // sample`); a spaced markup opener needs
        // credential evidence, like the closed
        // spaced spelling.
        // A spaced sentence/badge opener with no
        // closer is prose (`· SAMPLE DATA`,
        // `★ menu today`): spaced symmetric
        // wrappers judge at their paired closer,
        // and only quote/structural/symbol spaced
        // openers fail closed unclosed like their
        // glued twins.
        let spaced_prose_opener = spaced_opener && !is_spaced_wrapper_glyph(opener);
        // Parenthetical material inside the content
        // with only leading-joiner evidence is prose
        // (`'@SUM(A1)'`), as at the closer above.
        let weak_prose = weak_seen && !structure && !long_word && !first_count;
        // A double/spaced dash opener is flag/list
        // prefix material (`--token abc123 example…`),
        // judged by the key path, not an unclosed
        // wrapper spelling; a single glued hyphen
        // judges like its dash twins above.
        if !spaced_prose_opener
            && !weak_prose
            && !flag_dash
            && (evidence || (!bare_prose && bare && !spaced_opener && !all_stopwords))
        {
            return Some(Some((pos, norm.len(), norm.len())));
        }
    }
    None
}

/// Angle wrapper-name span (`<.hunterletters>`,
/// `<code hunterletters>`, `<1 hunterletters>`) at
/// `pos`: angle name material judges like bracket
/// and symbol wrapper material with no glyph
/// carveout — leading joiner, closing-glyph joiner,
/// count/short/long first word and newline-joined
/// name material arm whole, bounded with fail-closed
/// consumption past the bound. Only stopword/
/// placeholder/single-char/count name words are
/// structure; ordinary tag/attribute names arm
/// fail-closed as a documented benign conflict.
/// `None` means the name material stands and the
/// caller judges tagged content as before; a secret
/// name covers the tag, its closing-tag content when
/// present, and a non-stopword tail whole, so no
/// name or content material strands outside the span.
fn angle_wrapper_span(norm: &[Norm], pos: usize) -> Option<Option<(usize, usize, usize)>> {
    if norm.get(pos).map(|n| n.ch) != Some('<') {
        return None;
    }
    // A closer spelling (`</.hunterletters>`,
    // `< / hunterletters>`) is markup whatever joiner
    // it uses; an opener assignment
    // (`<theme=dark>`) is judged by the tag-material
    // path in the caller, like bracket assignment.
    let mut probe = pos + 1;
    while probe < norm.len() && matches!(norm[probe].ch, ' ' | '\n') {
        probe += 1;
    }
    let closer = norm.get(probe).map(|n| n.ch) == Some('/');
    let name = bracket_name_material(norm, pos + 1, '>', closer, true)?;
    if name.over_bound {
        return Some(Some((pos, norm.len(), norm.len())));
    }
    if !name.secret {
        return None;
    }
    let tag_end = if name.close_found {
        name.end + 1
    } else {
        name.end
    };
    // Closing-tag content (`<.hunterletters>field
    // </code>`) is covered whole; without a closer in
    // the bound, a non-stopword tail consumes whole
    // and stopword tail prose stands.
    match wrapper_close(norm, tag_end) {
        (Some((_, close_end)), _) => {
            let end = wrapper_tail_end(norm, close_end).unwrap_or(close_end);
            Some(Some((pos, end, end)))
        }
        (None, true) => Some(Some((pos, norm.len(), norm.len()))),
        (None, false) => {
            // A single-word angle name with an ordinary
            // tail and no closing tag is label/quote
            // material (`<results> sample`,
            // `<host>: menu`, guillemet spellings fold
            // to angle glyphs in the norm view), judged
            // by the label assignment; a wrapper
            // spelling (leading joiner, structure word,
            // joined name) and a stopword tail
            // (`<hunterletters> required`) arm whole.
            let single_word = !name.joined && !name.leading_joiner && !name.structure_word;
            match wrapper_tail_end(norm, tag_end) {
                Some(end) if !single_word => Some(Some((pos, end, end))),
                Some(_) => None,
                None => Some(Some((pos, tag_end, tag_end))),
            }
        }
    }
}

/// Parse the value after a key phrase ending at
/// `phrase_end`. Returns the span to replace.
fn parse_key_value(
    norm: &[Norm],
    phrase_end: usize,
    class: &KeyClass,
    quoted_key: bool,
) -> Option<(usize, usize, usize)> {
    let mut pos = skip_spaces(norm, phrase_end);
    let mut wrapper_sep = false;
    // Spaced symbol wrapper (`sid ⟦hunter secret⟧`):
    // content whole is the value.
    if pos > phrase_end {
        if let Some(span) = symbol_wrapper_span(norm, pos) {
            return span;
        }
        // Spaced marker opener without a closer
        // (`sid ⟦hunter …`, supplement-consumed closer):
        // separator material before a secret-ish value.
        // Benign badge prose (`sid ★ menu`) keeps its
        // class via the secret-ish gate.
        if norm
            .get(pos)
            .map(|n| is_marker_glyph(n.ch))
            .unwrap_or(false)
        {
            let mut after = pos;
            while after < norm.len() && is_marker_glyph(norm[after].ch) {
                after += 1;
            }
            let after = skip_spaces(norm, after);
            if after < norm.len()
                && norm[after].ch.is_alphanumeric()
                && peek_word(norm, after)
                    .map(|(_, _, w)| !is_stopword(&w) && !is_stopword_digit_word(&w))
                    .unwrap_or(false)
                && (secret_ish_value(norm, after, class.kind)
                    || credential_shaped_token(norm, after))
                // Digit-only follower is status/count
                // material (`code - 200`), and supplement
                // digit placeholders for ordinary tokens
                // must not arm it.
                && !norm[after..]
                    .iter()
                    .take_while(|n| !matches!(n.ch, ' ' | '\n'))
                    .all(|n| n.ch.is_ascii_digit())
            {
                // Wrapper content whole to the line end:
                // stopping at the first token strands the
                // tail (`sid ⟦hunter hunter2`).
                let mut end = after;
                while end < norm.len() && norm[end].ch != '\n' {
                    end += 1;
                }
                return Some((after, end, end));
            }
        }
    }
    // Closing markup of a tagged key (`<b>password</b>: …`):
    // skip the tag only when an explicit separator or a
    // credential-shaped value follows it, so prose like
    // `password <b>field</b> required` is untouched here.
    if let Some(tag_end) = html_tag_end(norm, pos) {
        let after = skip_spaces(norm, tag_end);
        // Tagged prose (`password <b>field</b> required`):
        // the `<` buried-separator path would otherwise
        // eat the tag opener as a separator. Only
        // stopword-only wrapper content is prose; a
        // stopword first word with a tail inside the
        // wrapper (`<code>field hunterletters</code>`)
        // is the value whole.
        if peek_word(norm, after)
            .map(|(_, _, w)| is_stopword(&w))
            .unwrap_or(false)
        {
            match wrapper_close(norm, after) {
                (Some((close_start, close_end)), _) => {
                    if content_all_stopwords(norm, after, close_start) {
                        if tag_material_secret(norm, pos, tag_end)
                            || tag_material_secret(norm, close_start, close_end)
                        {
                            return Some((pos, close_end, close_end));
                        }
                        if let Some(tail_end) = wrapper_tail_end(norm, close_end) {
                            return Some((after, tail_end, tail_end));
                        }
                        return None;
                    }
                    // Secret wrapper-name material stands
                    // outside a content-only span: cover
                    // the whole wrapper.
                    if tag_material_secret(norm, pos, tag_end)
                        || tag_material_secret(norm, close_start, close_end)
                    {
                        return Some((pos, close_end, close_end));
                    }
                    return Some((after, close_start, close_end));
                }
                (None, true) => {
                    return Some((after, norm.len(), norm.len()));
                }
                (None, false) => {
                    if !content_all_stopwords(norm, after, norm.len())
                        || tag_material_secret(norm, pos, tag_end)
                    {
                        return Some((after, norm.len(), norm.len()));
                    }
                    return None;
                }
            }
        }
        if matches!(
            norm.get(after).map(|n| n.ch),
            Some('=') | Some(':') | Some('|')
        ) || (after < norm.len()
            && norm[after].ch.is_alphanumeric()
            && credential_shaped_token(norm, after))
        {
            if norm.get(after).map(|n| n.ch.is_alphanumeric()) == Some(true) {
                // Implicit tagged value (`password
                // <code>SECRET</code>`): the tag is the
                // separator, not a value opener.
                wrapper_sep = true;
            }
            pos = after;
        }
    }
    // Closing quote of a quoted/JSON key, or a stray quote
    // directly before an explicit separator (`password": …`).
    // A spaced quote separator (`password " SECRET`,
    // backtick/curly-quote spellings fold to the same chars)
    // is also a separator when a secret-ish, non-stopword
    // value follows: without this the implicit-pair path
    // judged the quote as a value opener whose content
    // starts with a space and leaked the secret. Prose
    // (`password "field" required`, `password "rotation"
    // policy`) keeps the stopword gate.
    if pos < norm.len() && matches!(norm[pos].ch, '"' | '\'' | '`') {
        let after = skip_spaces(norm, pos + 1);
        if quoted_key
            || matches!(
                norm.get(after).map(|n| n.ch),
                Some('=') | Some(':') | Some('|')
            )
        {
            pos = after;
        } else if after > pos + 1
            && after < norm.len()
            && norm[after].ch.is_alphanumeric()
            && peek_word(norm, after)
                .map(|(_, _, w)| !is_stopword(&w) && !is_stopword_digit_word(&w))
                .unwrap_or(false)
            && (credential_shaped_token(norm, after) || secret_ish_value(norm, after, class.kind))
        {
            pos = after;
            wrapper_sep = true;
        }
    }
    // Explicit separator: `=`/`:`/`=>`/`->`, plus any
    // separator-joined or buried punctuation (`password/…`,
    // `password(…)`, `Digest:response=…`, `token|…`).
    // `-_.` joins are gated on a credential-shaped tail:
    // `password-hunter2secret` / `token.hunter2secret` /
    // `Bearer-hunter2secret` redact, while prose joins
    // (`password-rotation`, `secret.txt`, `bearer-token`)
    // survive.
    let identity_sep_ok =
        !class.identity || matches!(norm.get(pos).map(|n| n.ch), Some('=') | Some(':'));
    // Weak qualifier keys (`api`, `auth`, `key`, `code`,
    // `sid`, `refresh`, `private`) in credential position
    // arm on any non-stopword follower, letters-only
    // included (`api/hunterletters`, `api=hunterlet`):
    // a length/shape table for the follower re-opens the
    // letters-only leak every other arm fails closed on.
    // Documented benign class is the stopword follower
    // (`auth/login`, `api=true` stand). Ordinary path/
    // config followers (`api/docs`, `key/values`,
    // `code/review`, `api/v1`) now arm fail-closed —
    // the benign conflict is flagged in the PR, not
    // saved by a follower vocabulary/length exception.
    if class.path_weak && pos == phrase_end {
        // Slash/backslash segments (`api/hunterletters`,
        // `api/hunterletters/extra`, `api//hunterletters`,
        // `api/foo/bar`): every segment in credential
        // position judges — a letters-only secret is
        // exactly the segment that is not credential-
        // shaped, so a multi-segment/slash-run exemption
        // re-opens the leak one segment later. Only an
        // all-stopword segment run stands (`auth/login`);
        // ordinary path segments (`api/foo/bar`,
        // `api///endpoint`) arm fail-closed, flagged as
        // a benign conflict in the PR. The scan is
        // bounded; past the bound it fails closed rather
        // than rescanning a segment flood at every key.
        if matches!(norm.get(pos).map(|n| n.ch), Some('/') | Some('\\')) {
            let mut scan = pos;
            let mut saw_word = false;
            let mut all_stopword = true;
            while scan < norm.len()
                && scan - pos < 512
                && !matches!(
                    norm[scan].ch,
                    ' ' | '\n' | ',' | ';' | '&' | '|' | '"' | '\'' | '`'
                )
            {
                if norm[scan].ch.is_alphanumeric() {
                    let Some((_, word_end, word)) = peek_word(norm, scan) else {
                        break;
                    };
                    saw_word = true;
                    if !is_stopword(&word) && !is_stopword_digit_word(&word) {
                        all_stopword = false;
                        break;
                    }
                    scan = word_end;
                } else {
                    scan += 1;
                }
            }
            if saw_word && all_stopword && scan - pos < 512 {
                return None;
            }
        }
        // Qualifier-only keys (`api`/`refresh`/`private`)
        // with `=`/`:` and a stopword value are config
        // (`api=true` stands); any other value arms.
        if matches!(norm.get(pos).map(|n| n.ch), Some('=') | Some(':')) && class.qualifier_only {
            let tail = skip_spaces(norm, pos + 1);
            if peek_word(norm, tail)
                .map(|(_, _, w)| is_stopword(&w) || is_stopword_digit_word(&w))
                .unwrap_or(false)
            {
                return None;
            }
        }
    }
    let explicit = if wrapper_sep {
        true
    } else if identity_sep_ok
        && (starts_with_norm(norm, pos, "=>") || starts_with_norm(norm, pos, "->"))
    {
        pos += 2;
        true
    } else if identity_sep_ok
        && pos < norm.len()
        && !norm[pos].ch.is_alphanumeric()
        && !matches!(norm[pos].ch, ' ' | '"' | '\'' | '`')
        // Joiner material glued between key and follower
        // (`api_menu`, `api﹍menu`, `password★menu`) is
        // compound-name material, not an explicit
        // separator: the join arm below gates it on a
        // credential-shaped tail, whatever glyph spells
        // the join. Structural separators (`= : / | ; ,`)
        // are explicit credential position.
        && !is_marker_glyph(norm[pos].ch)
        // A bracket opening a planted marker is not a
        // buried separator (`Bearer [redacted] SECRET`).
        && placeholder_at(norm, pos).is_none()
    {
        let sep = norm[pos].ch;
        pos += 1;
        if sep == '=' && norm.get(pos).map(|n| n.ch) == Some('=') {
            pos += 1;
        }
        // Bracket index: `token[0]=SECRET` — skip `[0]`
        // so the real separator/value follow.
        if sep == '[' {
            let mut j = pos;
            while j < norm.len() && norm[j].ch.is_ascii_digit() {
                j += 1;
            }
            if j > pos && norm.get(j).map(|n| n.ch) == Some(']') {
                pos = j + 1;
            }
        }
        true
    } else if pos < norm.len() && (is_marker_glyph(norm[pos].ch) || norm[pos].ch == '/') && {
        // Join runs (`password--x`, `token..x`,
        // `api﹍x`, `password★x`), a join then space
        // (`password- x`), and identity slash joins
        // (`user/x`) — all gated on a credential-shaped,
        // non-prose tail so `password-rotation`,
        // `api﹍menu`, `password-reset123` and
        // `/run/media/user/USB` survive. A bare `/` join
        // for non-identity keys is the buried separator
        // above; here it only adds the identity case.
        let mut tail = pos;
        while tail < norm.len() && (is_marker_glyph(norm[tail].ch) || norm[tail].ch == '/') {
            tail += 1;
        }
        let tail = skip_spaces(norm, tail);
        tail > pos
            && tail < norm.len()
            && norm[tail].ch.is_alphanumeric()
            && peek_word(norm, tail)
                .map(|(_, _, word)| !is_stopword(&word) && !is_stopword_digit_word(&word))
                .unwrap_or(false)
            && credential_shaped_token(norm, tail)
            && (norm[pos].ch != '/' || class.identity)
            && {
                pos = tail;
                true
            }
    } {
        true
    } else {
        false
    };
    if explicit {
        // Separator runs are not the value (`password :=
        // SECRET`, `password: : SECRET`, `Bearer ; SECRET`).
        loop {
            let next = skip_blank(norm, pos);
            // Symbol wrapper (`password: ⟦hunter secret⟧`).
            if let Some(span) = symbol_wrapper_span(norm, next) {
                return span;
            }
            // YAML block scalar (`password: >-\n  SECRET`,
            // `|`, `>+`, `|-2`): folded/literal marker with
            // optional chomping/indent indicators, then a
            // newline (or a credential-shaped same-line
            // value). Without this the indicator itself was
            // consumed as the value and the secret on the
            // next line leaked.
            // YAML block scalar (`password: >-\n  SECRET`,
            // `|`, `>+`, `|-2`, `>- # comment\n  SECRET`,
            // same-line `>- SECRET` / `>-SECRET`): the
            // indicator in credential position makes what
            // follows the value — comment line, same-line
            // content, or next line alike. Same-line
            // content arms whatever its shape (letters-only
            // included); documented benign class is a
            // stopword (`> required`) or count prose
            // (`> 5 attempts`) after the indicator.
            let yaml_end = if next < norm.len() && matches!(norm[next].ch, '>' | '|') {
                // Indicator category: chomping/indent
                // material (`+`, `-`, digits) in any order
                // or multiplicity (`>-`, `>-2-`, `>+9`,
                // `|--`), then blank material — tabs fold
                // to spaces in the norm view, so
                // `>-\thunterletters` takes the same path
                // as `>- hunterletters`.
                let mut j = next + 1;
                while j < norm.len()
                    && (matches!(norm[j].ch, '+' | '-') || norm[j].ch.is_ascii_digit())
                {
                    j += 1;
                }
                let after = skip_spaces(norm, j);
                if after >= norm.len() || norm[after].ch == '\n' {
                    // Block content is multi-line: a
                    // stopword first block line does not
                    // shield a secret line after it.
                    if after < norm.len() {
                        if let Some(end) = yaml_block_tail_end(norm, after) {
                            return Some((next, end, end));
                        }
                        // Stopword-only block prose stands.
                        return None;
                    }
                    Some(j)
                } else if norm[after].ch == '#' {
                    // Comment to end of line, then the block
                    // value on the next line. Bounded scan;
                    // past the bound fail closed on the rest
                    // (returned directly below) rather than
                    // rescanning a hostile comment line at
                    // every key inside it.
                    let mut line_end = after;
                    while line_end < norm.len()
                        && norm[line_end].ch != '\n'
                        && line_end - after < 4096
                    {
                        line_end += 1;
                    }
                    if line_end < norm.len() && norm[line_end].ch != '\n' {
                        return Some((next, norm.len(), norm.len()));
                    }
                    // Non-stopword comment content is
                    // credential position too
                    // (`>- # hunterletters`): comment
                    // material does not shield its tail.
                    // Ordinary comment words arm fail-closed
                    // under the invariant, flagged in the PR.
                    if material_has_secret_word(norm, after, line_end) {
                        // Consume comment and block lines
                        // whole: stopping at the newline
                        // strands the block value.
                        let end = yaml_block_tail_end(norm, line_end).unwrap_or_else(|| {
                            let mut end = line_end;
                            if end < norm.len() {
                                end += 1;
                                while end < norm.len() && norm[end].ch != '\n' {
                                    end += 1;
                                }
                            }
                            end
                        });
                        return Some((after, end, end));
                    }
                    // Stopword comment + stopword-only
                    // block lines is prose whole; a secret
                    // block line at any depth arms.
                    if let Some(end) = yaml_block_tail_end(norm, line_end) {
                        return Some((after, end, end));
                    }
                    None
                } else {
                    // Whatever follows the indicator is
                    // block material, alphanumeric or not
                    // (`>* hunterletters`,
                    // `>"required"` then a block line,
                    // `>[required]`, `>(required)`): judge
                    // it whole with the block lines.
                    // Stopword/count prose after the
                    // indicator stands only when the whole
                    // material is stopword/count: a
                    // non-stopword tail (`> required
                    // hunterletters`, `> 5 hunterletters`)
                    // or a non-stopword block line arms.
                    // A same-line secret consumes the block
                    // lines whole too (`> hunterletters`
                    // then `hunterother`): stopping at the
                    // line end strands the next block line.
                    // Bounded line scans; past the bound
                    // fail closed.
                    let mut line_end = after;
                    while line_end < norm.len()
                        && norm[line_end].ch != '\n'
                        && line_end - after < 4096
                    {
                        line_end += 1;
                    }
                    if line_end < norm.len() && norm[line_end].ch != '\n' {
                        return Some((next, norm.len(), norm.len()));
                    }
                    if material_has_secret_word(norm, after, line_end) {
                        let end = yaml_block_tail_end(norm, line_end).unwrap_or(line_end);
                        return Some((after, end, end));
                    }
                    if let Some(end) = yaml_block_tail_end(norm, line_end) {
                        // Stopword/count line does not shield
                        // a secret block line at any depth.
                        return Some((after, end, end));
                    }
                    None
                }
            } else {
                None
            };
            if let Some(end) = yaml_end {
                pos = end;
            } else if next < norm.len() && matches!(norm[next].ch, '=' | ':' | ';' | '|') {
                pos = next + 1;
            } else if next < norm.len() && norm[next].ch == '>' && {
                // `>` is only the YAML folded-block
                // marker (`password: >\n  SECRET`) when a
                // newline or a credential-shaped value
                // follows; `password: > required` and
                // `password: > 5 attempts` are prose.
                let after = skip_blank(norm, next + 1);
                norm[next + 1..after].iter().any(|n| n.ch == '\n')
                    || (after < norm.len()
                        && norm[after].ch.is_alphanumeric()
                        && credential_shaped_token(norm, after))
            } {
                pos = next + 1;
            } else if let Some(tag_end) = html_tag_end(norm, next) {
                // Markup wrapper around the value
                // (`password: <code>SECRET</code>`): the
                // wrapper content whole is the value,
                // whatever spells it. Only stopword-only
                // content is tagged prose
                // (`password: <code>field</code> required`
                // stands); a stopword first word with a
                // tail inside (`<code>field
                // hunterletters</code>`) does not shield it.
                let after = skip_blank(norm, tag_end);
                if after < norm.len() {
                    match wrapper_close(norm, after) {
                        (Some((close_start, close_end)), _) => {
                            if let Some(verdict) = stopword_tag_wrapper(
                                norm,
                                next,
                                tag_end,
                                after,
                                close_start,
                                close_end,
                            ) {
                                return verdict;
                            }
                            if tag_material_secret(norm, next, tag_end)
                                || tag_material_secret(norm, close_start, close_end)
                            {
                                return Some((next, close_end, close_end));
                            }
                            if close_start > after {
                                return Some((after, close_start, close_end));
                            }
                        }
                        (None, true) => {
                            return Some((after, norm.len(), norm.len()));
                        }
                        (None, false) => {
                            if content_all_stopwords(norm, after, norm.len())
                                && !tag_material_secret(norm, next, tag_end)
                            {
                                return None;
                            }
                            return Some((after, norm.len(), norm.len()));
                        }
                    }
                }
                if after >= norm.len() {
                    // No wrapped content: the tag name itself
                    // is the value material (`password:
                    // <hunterletters>`), unless it is a
                    // stopword. Wrapper names alone in
                    // credential position fail closed.
                    let name_start = if norm.get(next + 1).map(|n| n.ch) == Some('/') {
                        next + 2
                    } else {
                        next + 1
                    };
                    if peek_word(norm, name_start)
                        .map(|(_, _, w)| {
                            is_stopword(&w)
                                || matches!(w.as_str(), "redacted" | "hidden" | "masked")
                        })
                        .unwrap_or(false)
                    {
                        // Placeholder tag (`password=
                        // <redacted>`) stays idempotent.
                        return None;
                    }
                    return Some((name_start, tag_end - 1, tag_end));
                }
                pos = tag_end;
            } else if norm.get(next).map(|n| n.ch) == Some('<')
                && norm
                    .get(next + 1)
                    .map(|n| !matches!(n.ch, ' ' | '\n'))
                    .unwrap_or(false)
            {
                // Wrapper material in credential position
                // never expires the judgement, whatever
                // spells it: tag-like past the bounded tag
                // scan (long attributes), unclosed, and
                // non-letter openers alike (`<!-- SECRET
                // -->`, `<?SECRET?>`, `<![CDATA[SECRET]]>`).
                // Consume through the wrapper close
                // (`-->`, `]]>`, `?>`, else the first `>`);
                // no close fails closed on the rest.
                // Stopword-only content is the documented
                // benign class (`<!-- required -->`).
                let mut close_end = norm.len();
                let mut j = next + 1;
                while j < norm.len() {
                    let rest = &norm[j..];
                    let closer = (rest.len() >= 3
                        && rest[0].ch == '-'
                        && rest[1].ch == '-'
                        && rest[2].ch == '>')
                        || (rest.len() >= 3
                            && rest[0].ch == ']'
                            && rest[1].ch == ']'
                            && rest[2].ch == '>')
                        || (rest.len() >= 2 && rest[0].ch == '?' && rest[1].ch == '>');
                    if closer {
                        close_end = j + if rest[0].ch == '?' { 2 } else { 3 };
                        break;
                    }
                    if norm[j].ch == '>'
                        && !matches!(norm.get(next + 1).map(|n| n.ch), Some('!') | Some('?'))
                    {
                        // Plain tag-like wrapper: first `>`
                        // ends the opener, content follows —
                        // fail closed on the rest rather than
                        // stranding it past the bound.
                        break;
                    }
                    j += 1;
                }
                if matches!(norm.get(next + 1).map(|n| n.ch), Some('!') | Some('?')) {
                    if content_all_stopwords(norm, next, close_end) {
                        if let Some(tail_end) = wrapper_tail_end(norm, close_end) {
                            return Some((next, tail_end, tail_end));
                        }
                        return None;
                    }
                    return Some((next, close_end, close_end));
                }
                return Some((next, norm.len(), norm.len()));
            } else if next + 1 < norm.len()
                && matches!(norm[next].ch, '`' | '~')
                && norm[next + 1].ch == norm[next].ch
            {
                // Markdown fence / quote run after the
                // separator, whatever its multiplicity
                // (``hunterletters``, ```hunterletters,
                // ~~hunterletters~~): fence material in
                // credential position must not expire the
                // judgement at a run-length table. The
                // fence-then-newline form
                // (`password:\n```\nSECRET\n```) skips the
                // fence line and judges the block. Same-line
                // content is the value whole with its block:
                // an info-string-shaped secret
                // (```hunterletters then a prose line) is
                // indistinguishable from ```rust, so the
                // invariant consumes content through the
                // closing fence (or EOF) and flags the
                // benign info-string conflict in the PR
                // rather than exempting a single token.
                let fence = norm[next].ch;
                let mut run_end = next;
                while run_end < norm.len() && norm[run_end].ch == fence {
                    run_end += 1;
                }
                // Bounded line scan: an unbounded walk to
                // the newline at every fence in a no-newline
                // flood is quadratic. Past the bound the
                // content is the value (fail closed).
                let mut line_end = run_end;
                while line_end < norm.len() && norm[line_end].ch != '\n' && line_end - next < 1024 {
                    line_end += 1;
                }
                let content = skip_spaces(norm, run_end);
                if content < line_end {
                    // Consume through the closing fence run
                    // (unbounded consumption, linear: the
                    // caller resumes past it), else EOF.
                    let mut end = content;
                    let close_min = (run_end - next).min(3);
                    while end < norm.len() {
                        if norm[end].ch == fence {
                            let mut run = end;
                            while run < norm.len() && norm[run].ch == fence {
                                run += 1;
                            }
                            if run - end >= close_min {
                                return Some((content, run, run));
                            }
                            end = run;
                            continue;
                        }
                        end += 1;
                    }
                    return Some((content, norm.len(), norm.len()));
                }
                pos = line_end;
            } else {
                pos = next;
                break;
            }
        }
    } else {
        // Implicit pair: a separator must actually separate
        // key and value (`password hunter`, `password_hunter`,
        // `password.hunter`, `password "hunter"`). A key at
        // the end of the text, or followed by sentence
        // punctuation, has no value here.
        if class.compound && !class.qualifier_ok {
            return None;
        }
        // Quoted key: `pos` already sits past the closing
        // quote (`"password" "hunter2secret"`,
        // `"password" hunter2secret`); resetting to
        // `phrase_end` judged the gap between the quotes.
        let mut p = if quoted_key { pos } else { phrase_end };
        let mut saw_separator = quoted_key;
        while p < norm.len() && matches!(norm[p].ch, ' ' | '\n' | '_' | '+') {
            saw_separator = true;
            p += 1;
        }
        if !saw_separator
            && !matches!(
                norm.get(p).map(|n| n.ch),
                Some('"') | Some('\'') | Some('`')
            )
        {
            return None;
        }
        pos = p;
    }
    // Copula: `password is hunter2` (but `password is
    // required` stays a status phrase via the stopword gate).
    if let Some((_, word_end, word)) = peek_word(norm, pos) {
        if matches!(word.as_str(), "is" | "was" | "equals") {
            // `password is: hunter2secret` — copula, then a
            // separator run, then the value.
            let mut after = skip_blank(norm, word_end);
            while after < norm.len() && matches!(norm[after].ch, '=' | ':' | ';' | '|') {
                after = skip_blank(norm, after + 1);
            }
            if after < norm.len()
                && peek_word(norm, after)
                    .map(|(_, _, w)| is_stopword(&w))
                    .unwrap_or(false)
            {
                // Status phrase: `password: is required`.
                return None;
            }
            if after < norm.len() {
                pos = after;
            }
        } else if word == "value" {
            // Attribute container: `<password value="…"/>`,
            // `password value=…` — the value follows `value=`.
            let mut after = skip_blank(norm, word_end);
            if after < norm.len() && matches!(norm[after].ch, '=' | ':') {
                after = skip_blank(norm, after + 1);
                if after < norm.len() {
                    pos = after;
                }
            }
        }
    }
    if pos >= norm.len() {
        return None;
    }
    // Implicit fence/quote run (`password
    // ``hunterletters```): multiplicity does not expire
    // the judgement outside explicit position either.
    if pos + 1 < norm.len() && matches!(norm[pos].ch, '`' | '~') && norm[pos + 1].ch == norm[pos].ch
    {
        let fence = norm[pos].ch;
        let mut content = pos;
        while content < norm.len() && norm[content].ch == fence {
            content += 1;
        }
        let content = skip_spaces(norm, content);
        let mut end = content;
        while end < norm.len() {
            if norm[end].ch == fence {
                let mut run = end;
                while run < norm.len() && norm[run].ch == fence {
                    run += 1;
                }
                if run - end >= 2 {
                    if material_has_secret_word(norm, content, end) {
                        return Some((content, run, run));
                    }
                    return None;
                }
                end = run;
                continue;
            }
            end += 1;
        }
        if material_has_secret_word(norm, content, end) {
            return Some((content, end, end));
        }
        return None;
    }
    // Placeholder values are not trusted (residuals): a
    // planted `<redacted>`/`[hidden]`/`[redacted]`/`***`
    // must not shield the real secret behind it
    // (`password=<redacted> hunter2`, `Bearer [hidden]
    // abcdef…`, glued `<redacted>hunter2`). Consume a
    // following value span exactly as a real value would
    // be consumed; a following status/stopword keeps the
    // placeholder idempotent (`password=<redacted> entry`).
    // Single ASCII marker material after an explicit
    // separator (`sid:- hunterletters`, `sid:# …`,
    // `sid:. …`, `sid:~ …`, spaced `sid: - …`) is a
    // planted marker whatever its count: multiplicity
    // is the bare-marker category, but credential
    // position after a separator judges the glyph as
    // marker material and its tail as the value.
    // Benign status material stands via the tail
    // judgement below (`code - 200` has no explicit
    // separator and never reaches this arm).
    let single_marker_len = if explicit
        && placeholder_at(norm, pos).is_none()
        && norm
            .get(pos)
            .map(|n| is_marker_glyph(n.ch))
            .unwrap_or(false)
    {
        let mut end = pos;
        while end < norm.len() && end - pos < 64 && is_marker_glyph(norm[end].ch) {
            end += 1;
        }
        let delimited = end >= norm.len()
            || matches!(norm[end].ch, ' ' | '\n')
            || is_marker_tail_delimiter(norm[end].ch);
        if delimited {
            Some(end - pos)
        } else {
            None
        }
    } else {
        None
    };
    let placeholder_len = placeholder_at(norm, pos).or(single_marker_len);
    if let Some(marker_len) = placeholder_len {
        // Advance past any run of planted markers,
        // wrappers, quotes and structured delimiters:
        // `token=[redacted] [redacted] SECRET`,
        // `token=[redacted] "SECRET"`, `token=[redacted],123456`.
        let mut after = pos + marker_len;
        let glued = after < norm.len() && norm[after].ch.is_alphanumeric();
        let mut next = after;
        let mut markers = 0usize;
        let mut marker_flood = false;
        loop {
            let mut advanced = false;
            while next < norm.len() && is_marker_tail_delimiter(norm[next].ch) {
                next += 1;
                advanced = true;
            }
            let spaced = skip_spaces(norm, next);
            if spaced > next {
                next = spaced;
                advanced = true;
            }
            if let Some(len) = placeholder_at(norm, next) {
                markers += 1;
                if markers > 16 {
                    // Marker flood: fail closed and consume
                    // the run as one value instead of walking
                    // it marker by marker.
                    marker_flood = true;
                    break;
                }
                next += len;
                after = next;

                continue;
            }
            if !advanced {
                break;
            }
            if next < norm.len() && norm[next].ch.is_alphanumeric() {
                break;
            }
        }
        // A tail on a later line is consumed when it is
        // credential-shaped, or a long letters-only word in
        // credential position (fail closed:
        // `token=[redacted]\nhunterletters`); short
        // next-line prose (`password=[redacted]\nWeekly`)
        // survives.
        let crossed_newline = norm[after..next].iter().any(|n| n.ch == '\n');
        let structured_tail = next > after
            && next < norm.len()
            && norm[next].ch.is_alphanumeric()
            && credential_shaped_token(norm, next);
        let consume = glued
            || marker_flood
            || structured_tail
            || (next < norm.len()
                && norm[next].ch.is_alphanumeric()
                && peek_word(norm, next)
                    .map(|(_, _, word)| !is_stopword(&word) && !is_stopword_digit_word(&word))
                    .unwrap_or(true)
                && ((!crossed_newline
                    && (matches!(
                        class.kind,
                        KeyKind::Header | KeyKind::Digest | KeyKind::Password
                    ) || secret_ish_value(norm, next, class.kind)))
                    || (crossed_newline && crossed_newline_long_tail(norm, next, class.kind))
                    || credential_shaped_token(norm, next)));
        if !consume {
            if single_marker_len.is_some() {
                // Marker glyph with only stopword/count
                // tail prose is punctuation, not a value.
                return None;
            }
            return Some((pos, after, after));
        }
        let mut end = if glued { after } else { next };
        while end < norm.len() {
            let ch = norm[end].ch;
            let stop = if marker_flood {
                ch == '\n'
            } else {
                match class.kind {
                    KeyKind::Header | KeyKind::Digest => {
                        matches!(ch, '\n' | '}' | ']' | ')' | '>' | '|')
                    }
                    KeyKind::Password | KeyKind::Scheme => {
                        matches!(ch, '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|')
                    }
                    KeyKind::Code | KeyKind::Single => matches!(
                        ch,
                        ' ' | '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|'
                    ),
                }
            };
            if stop {
                break;
            }
            end += 1;
        }
        while end > pos && matches!(norm[end - 1].ch, '.' | '!' | '?' | ':' | '\u{2026}') {
            end -= 1;
        }
        return Some((pos, end.max(after), end.max(after)));
    }
    // Quoted value: replace the contents, keep the quotes.
    // Quote stack: an other-quote inside is literal, an
    // escaped quote does not toggle, and a value-opening
    // quote after `=`/`:` nests instead of closing
    // (`"a password="SECRETone SECRETtwo" b"`).
    if matches!(norm[pos].ch, '"' | '\'' | '`') {
        let quote = norm[pos].ch;
        let content_start = pos + 1;
        let mut end = content_start;
        let mut depth = 1usize;
        while end < norm.len() {
            let ch = norm[end].ch;
            if ch == '\\' && end + 1 < norm.len() {
                end += 2;
                continue;
            }
            // An explicitly opened quote consumes across
            // newlines until it closes: stopping at the
            // line end leaks the later lines of a quoted
            // passphrase. (Unquoted consumption still stops
            // at the original newline.)
            if ch == quote {
                let prev = if end > content_start {
                    norm[end - 1].ch
                } else {
                    ' '
                };
                // Apostrophe inside a single-quoted passphrase
                // (`'don't hunter2secret'`) and YAML doubled
                // quotes (`'don''t …'`) do not close it.
                if quote == '\''
                    && prev.is_alphanumeric()
                    && norm
                        .get(end + 1)
                        .map(|n| n.ch.is_alphanumeric())
                        .unwrap_or(false)
                {
                    end += 1;
                    continue;
                }
                if quote == '\''
                    && norm.get(end + 1).map(|n| n.ch) == Some('\'')
                    && norm
                        .get(end + 2)
                        .map(|n| n.ch.is_alphanumeric() || n.ch == ' ')
                        .unwrap_or(false)
                {
                    end += 2;
                    continue;
                }
                if matches!(prev, '=' | ':' | '(' | '[' | '{' | ',' | ';' | '<')
                    && norm.get(end + 1).map(|n| n.ch.is_alphanumeric()) == Some(true)
                {
                    depth += 1;
                    end += 1;
                    continue;
                }
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            end += 1;
        }
        if end == content_start {
            return None;
        }
        if !explicit {
            if let Some((_, _, word)) = peek_word(norm, content_start) {
                if is_stopword(&word) {
                    return None;
                }
            }
            if !secret_ish_value(norm, content_start, class.kind) {
                return None;
            }
        }
        let next = if end < norm.len() { end + 1 } else { end };
        // Quoted planted marker (`token="[redacted]"
        // SECRET`) does not shield the following tail.
        let content: String = norm[content_start..end].iter().map(|n| n.ch).collect();
        if PLACEHOLDERS.contains(&content.as_str()) {
            // Structured/spaced/quoted tail alike:
            // `token="***",SECRET`, `token="***" SECRET`.
            let mut after = next;
            let mut markers = 0usize;
            let mut marker_flood = false;
            loop {
                let mut advanced = false;
                while after < norm.len() && is_marker_tail_delimiter(norm[after].ch) {
                    after += 1;
                    advanced = true;
                }
                let spaced = skip_spaces(norm, after);
                if spaced > after {
                    after = spaced;
                    advanced = true;
                }
                if let Some(len) = placeholder_at(norm, after) {
                    markers += 1;
                    if markers > 16 {
                        marker_flood = true;
                        break;
                    }
                    after += len;

                    continue;
                }
                if !advanced || (after < norm.len() && norm[after].ch.is_alphanumeric()) {
                    break;
                }
            }
            // Same-line parity only for the class-kind
            // letters-only rule (see the unquoted branch):
            // a later line's prose is not a tail.
            let crossed_newline = norm[next..after].iter().any(|n| n.ch == '\n');
            // Parity with the unquoted placeholder branch:
            // a letters-only secret-ish tail behind a quoted
            // marker (`token="***" hunterletters`) consumes
            // exactly as `token=[redacted] hunterletters`
            // does, not only credential-shaped tails.
            if marker_flood
                || (after < norm.len()
                    && norm[after].ch.is_alphanumeric()
                    && peek_word(norm, after)
                        .map(|(_, _, word)| !is_stopword(&word) && !is_stopword_digit_word(&word))
                        .unwrap_or(false)
                    && ((!crossed_newline
                        && (matches!(
                            class.kind,
                            KeyKind::Header | KeyKind::Digest | KeyKind::Password
                        ) || secret_ish_value(norm, after, class.kind)))
                        || (crossed_newline && crossed_newline_long_tail(norm, after, class.kind))
                        || credential_shaped_token(norm, after)))
            {
                let mut tail = after;
                while tail < norm.len()
                    && !(norm[tail].ch == '\n'
                        // A marker flood consumes through
                        // delimiters to the line end, matching
                        // the unquoted/bare branches: stopping
                        // at `,` stranded a delimiter tail
                        // behind a quoted-marker flood.
                        || (!marker_flood
                            && matches!(
                                norm[tail].ch,
                                ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|'
                            )))
                {
                    tail += 1;
                }
                return Some((content_start, tail, tail));
            }
        }
        return Some((content_start, end, next));
    }
    // Bracket-spelled wrapper before the list arm:
    // `[code]hunterletters[/code]` content whole.
    if let Some(span) = bracket_wrapper_span(norm, pos) {
        return span;
    }
    // Bracketed list value: `password=[a, b]`,
    // `token={a; b}` — every element is credential
    // position, not just the first. Quote-aware (a `]`
    // inside quotes does not close the list) and an
    // opened bracket consumes across newlines until it
    // closes, so later elements cannot leak.
    if matches!(norm[pos].ch, '[' | '{' | '(') {
        let (open, close) = match norm[pos].ch {
            '[' => ('[', ']'),
            '{' => ('{', '}'),
            _ => ('(', ')'),
        };
        let mut depth = 0usize;
        let mut end = pos;
        let mut quote: Option<char> = None;
        while end < norm.len() {
            let ch = norm[end].ch;
            if let Some(q) = quote {
                if ch == '\\' && end + 1 < norm.len() {
                    end += 2;
                    continue;
                }
                if ch == q {
                    quote = None;
                }
                end += 1;
                continue;
            }
            if matches!(ch, '"' | '\'' | '`') {
                quote = Some(ch);
            } else if ch == open {
                depth += 1;
            } else if ch == close {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            end += 1;
        }
        let content_end = end.min(norm.len());
        if content_end > pos + 1 {
            let next = if end < norm.len() && norm[end].ch == close {
                end + 1
            } else {
                end
            };
            return Some((pos + 1, content_end, next));
        }
        return None;
    }
    // Value starting with sentence punctuation:
    // `password: .hunter2secret` — the punctuation is not
    // the value, and the tail must not stand alone.
    if explicit && matches!(norm[pos].ch, '.' | ',' | ';' | '!' | '?' | '~' | '#') {
        let mut tail = pos;
        while tail < norm.len() && matches!(norm[tail].ch, '.' | ',' | ';' | '!' | '?' | '~' | '#')
        {
            tail += 1;
        }
        if tail < norm.len()
            && norm[tail].ch.is_alphanumeric()
            && credential_shaped_token(norm, tail)
        {
            pos = tail;
        }
    }
    // Unquoted value must start with value characters, not
    // sentence punctuation.
    if matches!(
        norm[pos].ch,
        ' ' | '\n' | ',' | ';' | '}' | ']' | ')' | '>' | '|' | '.' | '!' | '?' | ':' | '=' | '&'
    ) {
        return None;
    }
    if !explicit {
        if let Some((_, _, word)) = peek_word(norm, pos) {
            if is_stopword(&word) {
                return None;
            }
        }
        if !secret_ish_value(norm, pos, class.kind) {
            return None;
        }
    }
    if class.plain_desktop {
        if let Some((_, _, word)) = peek_word(norm, pos) {
            if matches!(
                word.as_str(),
                "gnome"
                    | "wayland"
                    | "plasma"
                    | "xfce"
                    | "kde"
                    | "mate"
                    | "cinnamon"
                    | "sway"
                    | "hyprland"
                    | "ubuntu"
                    | "xorg"
                    | "x11"
            ) {
                return None;
            }
        }
    }
    if class.kind == KeyKind::Code {
        // `code=200` is a status, not a one-time code.
        let mut e = pos;
        while e < norm.len() && norm[e].ch.is_ascii_digit() {
            e += 1;
        }
        if e > pos && e - pos < 4 {
            return None;
        }
    }
    if class.kind == KeyKind::Single {
        // Count prose: `tokens: 5 remaining` — a short
        // digit-only value followed by a prose word is a
        // count, not a credential. Longer digit values
        // (PIN-shaped) still redact.
        let mut e = pos;
        while e < norm.len() && norm[e].ch.is_ascii_digit() {
            e += 1;
        }
        if e > pos && e - pos < 6 {
            let after = skip_spaces(norm, e);
            if after > e
                && peek_word(norm, after)
                    .map(|(_, _, w)| w.chars().all(|c| c.is_ascii_alphabetic()))
                    .unwrap_or(false)
            {
                return None;
            }
        }
    }
    let mut end = pos;
    while end < norm.len() {
        let ch = norm[end].ch;
        let stop = match class.kind {
            // Headers/digest parameter lists run to the end
            // (or a closing bracket): `Cookie: a=1; b=2`.
            KeyKind::Header | KeyKind::Digest => {
                matches!(ch, '\n' | '}' | ']' | ')' | '>' | '|')
            }
            // Passphrases contain spaces; stop at structural
            // delimiters so JSON/query neighbours survive.
            // All kinds stop at the original newline.
            KeyKind::Password | KeyKind::Scheme => matches!(
                ch,
                '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
            ),
            KeyKind::Code | KeyKind::Single => matches!(
                ch,
                ' ' | '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|' | '"' | '\'' | '`'
            ),
        };
        if stop {
            break;
        }
        end += 1;
    }
    // List continuation: `Bearer a, b`, `password=a|b`,
    // `Bearer a & b` — a credential-shaped element after
    // `,`/`;`/`&`/`|` is still credential position,
    // quoted and digit-only elements included. Innocent
    // neighbours (`password=a, retry`, `token=a, theme=dark`)
    // survive: the next element must be credential-shaped
    // and not a key=value pair of its own.
    loop {
        if end >= norm.len() || !matches!(norm[end].ch, ',' | ';' | '&' | '|') {
            break;
        }
        let mut next = skip_spaces(norm, end + 1);
        // Quoted element: judge inside the quotes.
        let quoted = next < norm.len() && matches!(norm[next].ch, '"' | '\'' | '`');
        if quoted {
            next += 1;
        }
        if next >= norm.len() || !norm[next].ch.is_alphanumeric() {
            break;
        }
        if peek_word(norm, next)
            .map(|(_, _, word)| is_stopword(&word) || is_stopword_digit_word(&word))
            .unwrap_or(false)
        {
            break;
        }
        // Own key=value element: judged on its own key.
        let mut probe = next;
        while probe < norm.len() && norm[probe].ch.is_alphanumeric() {
            probe += 1;
        }
        if matches!(norm.get(probe).map(|n| n.ch), Some('=') | Some(':')) {
            break;
        }
        if !credential_shaped_token(norm, next) {
            break;
        }
        end = next;
        while end < norm.len()
            && !matches!(
                norm[end].ch,
                ' ' | '\n' | ',' | ';' | '&' | '}' | ']' | ')' | '>' | '|'
            )
        {
            end += 1;
        }
    }
    // Sentence punctuation after the value is not part of it.
    while end > pos && matches!(norm[end - 1].ch, '.' | '!' | '?' | ':' | '\u{2026}') {
        end -= 1;
    }
    if end <= pos {
        return None;
    }
    Some((pos, end, end))
}

/// Separator characters that join key words: every
/// non-alphanumeric, terminators (`:`/`=`, quote
/// delimiters, markup brackets) included. Admission
/// strips the same category when normalising extra
/// keys, so the two judgements cannot drift apart:
/// phrase collection crosses terminators and the
/// longest-prefix classification plus the value guards
/// in `parse_key_value` decide whether a crossed
/// terminator joined a key (`pass:word: …`) or
/// separated a key from its value (`password: …`).
/// Folded (fullwidth/curly) and encoded (`%3A`,
/// `&#58;`, literal `\u003a`) terminators decode to
/// the same characters in `norm_stream`, so they take
/// the same path.
fn is_key_separator(ch: char) -> bool {
    !ch.is_alphanumeric()
}

/// Match a (possibly spaced/quoted/compound) key followed
/// by a value at `i`. Key phrases are tried longest-first
/// so `api key = …` and `p a s s w o r d = …` classify as
/// the whole key, while `password hunter` still matches on
/// the one-word prefix.
fn match_key_value(norm: &[Norm], i: usize, ctx: &Ctx) -> Option<(usize, usize, usize)> {
    // A wrapper name is markup, not a key:
    // `[code]field[/code] required` must not re-judge
    // `code` inside the brackets. The first name word
    // may sit behind a leading joiner run
    // (`[.hunterletters]`, `[--hunterletters]`,
    // `[ hunterletters]`, `[/.hunterletters]`), and
    // the same material judges in every wrapper
    // spelling with no glyph carveout: closing-glyph
    // leading joiners (`[)hunterletters]`,
    // `()hunterletters)`, `[}hunterletters]`), angle
    // (`<.hunterletters>`, `<code hunterletters>`),
    // symbol (`⟦.hunterletters⟧`,
    // `⟦code hunterletters⟧`), quote
    // (`«code hunterletters»`, `“.hunterletters”`)
    // and structural (`` `code hunterletters` ``,
    // `|code hunterletters|`, `/code hunterletters/`)
    // wrappers alike — wrapper-glyph judgement is
    // category-generative, not an enumerated list.
    // Joiner position must not expire the name
    // judgement, so look back over the whole joiner
    // run (closing glyphs and newlines included) to
    // the wrapper opener. The run between two words
    // is scanned once per following word, so joiner
    // floods stay linear. Markup brackets outrank
    // angle, angle outranks mirrored symbol glyphs,
    // mirrored glyphs outrank parentheses, and
    // parentheses outrank generic wrapper glyphs, so
    // a nested spelling is judged at its markup
    // wrapper instead of expiring at an inner joiner.
    // A generic wrapper glyph opens bare entry glued
    // to its content at a word boundary
    // (`*hunterletters*`, `«hunterletters»`) or
    // spaced before it, whatever glyph category
    // spells it (`« code hunterletters »`,
    // `★ code hunterletters ★ required`,
    // `$ code hunterletters $ required`,
    // `) code hunterletters ) required`); the
    // content/tail judgement, not a glyph list,
    // keeps sentence punctuation
    // (`Hello. World.`), spaced dashes/badges
    // (`— Linux · readiness`, `★ menu today`) and
    // dotted labels (`config.json`) standing as
    // the documented prose class.
    if i > 0 && norm[i].ch.is_alphanumeric() && !norm[i - 1].ch.is_alphanumeric() {
        let mut run_start = i;
        while run_start > 0 && !norm[run_start - 1].ch.is_alphanumeric() {
            run_start -= 1;
        }
        // Suffix glued to the word, after the last
        // space/newline in the run.
        let mut glued_start = run_start;
        for k in run_start..i {
            if matches!(norm[k].ch, ' ' | '\n') {
                glued_start = k + 1;
            }
        }
        let mut markup = None;
        let mut angle = None;
        let mut symbol = None;
        let mut paren = None;
        let mut generic_glued = None;
        let mut generic_spaced = None;
        for k in run_start..i {
            match norm[k].ch {
                '[' | '{' => markup = Some(k),
                '<' => angle = Some(k),
                '(' => paren = Some(k),
                // A symbol glyph glued to a preceding
                // word/digit is badge material
                // (`1★1★…menu`), not a wrapper opener;
                // the opener sits at a boundary.
                ch if is_symbol_wrapper_glyph(ch)
                    && (k == 0 || !norm[k - 1].ch.is_alphanumeric()) =>
                {
                    symbol = Some(k)
                }
                _ => {}
            }
            // Generic wrapper glyph at a boundary,
            // glued to the content (the suffix after
            // the last space, itself preceded by a
            // space or the start) or spaced before
            // it, whatever glyph category spells it.
            // A glued glyph outranks a spaced one
            // (`. ★code …` judges at the badge, not
            // the sentence dot). A glyph glued to
            // the preceding word (`config.json`,
            // `a/b`) is label/path material, not an
            // opener.
            if is_wrapper_glyph(norm[k].ch) && (k == 0 || !norm[k - 1].ch.is_alphanumeric()) {
                if k >= glued_start && (glued_start > run_start || run_start == 0) {
                    if generic_glued.is_none() {
                        generic_glued = Some(k);
                    }
                } else if k < glued_start && generic_spaced.is_none() {
                    generic_spaced = Some(k);
                }
            }
        }
        let generic = generic_glued.or(generic_spaced);
        let candidate = markup.or(angle).or(symbol).or(paren).or(generic);
        if let Some(pos) = candidate {
            match norm[pos].ch {
                // A markup bracket glued to an assignment
                // separator (`host=[sample]`) is value
                // material judged by its key assignment
                // (and consumer metadata exemptions), not
                // a bare wrapper name; credential-position
                // values still judge whole at the key.
                '[' | '{' if pos > 0 && matches!(norm[pos - 1].ch, '=' | ':') => {}
                '[' | '{' | '(' => {
                    // Closing wrapper name (`[/code]`,
                    // `[/.hunterletters]`,
                    // `[/ code hunterletters]`,
                    // `[/)hunterletters]`): markup, and
                    // any tail was judged at the opener.
                    // Secret closing-name material judges
                    // here too, whole, whatever joiner or
                    // encoding spells it, and a name past
                    // the judging bound fails closed instead
                    // of expiring, so a bare closer does not
                    // shield its own name. Stopword closer
                    // names stand.
                    let mut probe = pos + 1;
                    while probe < i && matches!(norm[probe].ch, ' ' | '\n') {
                        probe += 1;
                    }
                    if norm.get(probe).map(|n| n.ch) == Some('/') {
                        let close = match norm[pos].ch {
                            '[' => ']',
                            '(' => ')',
                            _ => '}',
                        };
                        if let Some(name) =
                            bracket_name_material(norm, probe + 1, close, true, norm[pos].ch != '(')
                        {
                            if name.over_bound {
                                return Some((pos, norm.len(), norm.len()));
                            }
                            if name.secret {
                                let end = if name.close_found {
                                    name.end + 1
                                } else {
                                    name.end
                                };
                                let end = wrapper_tail_end(norm, end).unwrap_or(end);
                                return Some((pos, end, end));
                            }
                            return None;
                        }
                    } else if let Some(span) = bracket_wrapper_span_inner(norm, pos, true) {
                        return span;
                    }
                }
                '<' => {
                    if let Some(span) = angle_wrapper_span(norm, pos) {
                        return span;
                    }
                }
                _ => {
                    if let Some(span) = generic_wrapper_span(norm, pos) {
                        return span;
                    }
                }
            }
        }
    }
    // A tag name is markup, not a key, when the tagged
    // content is prose: `password: <code>field</code>
    // required` must not re-judge `code` as a credential
    // key with `>` as its separator (the stopword gate in
    // the value wrapper is bypassed by that path). Tagged
    // secrets (`<code>hunter2secret</code>`) still judge.
    let tag_start = if i > 0 && norm[i - 1].ch == '<' {
        Some(i - 1)
    } else if i > 1 && norm[i - 1].ch == '/' && norm[i - 2].ch == '<' {
        Some(i - 2)
    } else {
        None
    };
    if let Some(tag_start) = tag_start {
        if let Some(tag_end) = html_tag_end(norm, tag_start) {
            // Blank material, newline included: a stopword
            // next line after a closing tag
            // (`</code>` then `required`) is the tail the
            // wrapper judgement already stood, not a value
            // for the tag name re-judged as a key.
            let after = skip_blank(norm, tag_end);
            if peek_word(norm, after)
                .map(|(_, _, w)| is_stopword(&w))
                .unwrap_or(false)
            {
                // Stopword-only wrapper content is prose;
                // a stopword first word with a tail inside
                // (`<code>field hunterletters</code>`) is
                // judged whole, not shielded by the tag.
                match wrapper_close(norm, after) {
                    (Some((close_start, close_end)), _) => {
                        if let Some(verdict) = stopword_tag_wrapper(
                            norm,
                            tag_start,
                            tag_end,
                            after,
                            close_start,
                            close_end,
                        ) {
                            return verdict;
                        }
                        if tag_material_secret(norm, tag_start, tag_end)
                            || tag_material_secret(norm, close_start, close_end)
                        {
                            let end = wrapper_tail_end(norm, close_end).unwrap_or(close_end);
                            return Some((tag_start, end, end));
                        }
                        return Some((after, close_start, close_end));
                    }
                    (None, true) => {
                        // Past the close bound the whole
                        // wrapper fails closed, tag
                        // material included: a span
                        // starting at the content would
                        // strand secret name material.
                        return Some((tag_start, norm.len(), norm.len()));
                    }
                    (None, false) => {
                        if content_all_stopwords(norm, after, norm.len())
                            && !tag_material_secret(norm, tag_start, tag_end)
                        {
                            return None;
                        }
                        if tag_material_secret(norm, tag_start, tag_end) {
                            let end = wrapper_tail_end(norm, tag_end).unwrap_or(tag_end);
                            return Some((tag_start, end, end));
                        }
                        return Some((after, norm.len(), norm.len()));
                    }
                }
            }
        }
    }
    let mut pos = i;
    let mut quoted_key = false;
    if norm[pos].ch == '\\'
        && matches!(
            norm.get(pos + 1).map(|n| n.ch),
            Some('"') | Some('\'') | Some('`')
        )
    {
        quoted_key = true;
        pos += 2;
    } else if matches!(norm[pos].ch, '"' | '\'' | '`') {
        quoted_key = true;
        pos += 1;
    }
    // Collect words joined by separator runs: any
    // non-alphanumeric run joins (`api_key`, `x-api-key`,
    // `pass.word`, `vault/ref`, `vault~ref`), terminators
    // included (`pass:word`, `vault=ref`, `vault"ref`),
    // matching admission, which strips every
    // non-alphanumeric when normalising — a finite
    // separator list would admit keys whose own spelling
    // then leaks. Crossing a terminator does not by
    // itself make the fused phrase a key: prefixes are
    // tried longest-first below and only a prefix that
    // classifies, with a value the guards accept, matches.
    // Stack buffers only: this runs at every word boundary
    // and must not allocate per boundary. The word cap
    // derives from the admitted keys, not from their mere
    // presence: every word is at least one normalised
    // character, so a phrase with more words than the
    // longest admitted key can never match it, and a short
    // extra key leaves the historical built-in word cap
    // untouched, so separator floods stay cheap. Phrase
    // characters run to the classification bound instead:
    // compound forms classify past any admitted/exact key
    // (an extra key plus an `id`/`value`/`code` suffix, an
    // extra key with a glued qualifier, a qualifier plus
    // `key`), so a phrase cap derived from the admitted
    // keys alone would strand those phrases unclassified.
    let word_cap = 16.max(ctx.max_extra_key_chars).min(MAX_EXTRA_KEY_CHARS);
    let phrase_cap = MAX_EXTRA_KEY_CHARS;
    let mut words = [(0usize, 0usize); MAX_EXTRA_KEY_CHARS];
    // Separator run after each word contained a terminator
    // (`:`/`=`/quote/bracket): the whole-consumption guard
    // below only re-judges a shorter prefix when the
    // winning phrase actually crossed one past it.
    let mut terminator_after = [false; MAX_EXTRA_KEY_CHARS];
    let mut word_count = 0usize;
    let mut phrase_chars = 0usize;
    while word_count < word_cap {
        let start = pos;
        while pos < norm.len() && norm[pos].ch.is_alphanumeric() {
            pos += 1;
        }
        if pos == start {
            break;
        }
        // A word past the extra-key admission bound can
        // never be (part of) an admitted key; stop the
        // phrase there. The bound is in characters, the
        // same unit admission judges.
        phrase_chars += pos - start;
        words[word_count] = (start, pos);
        word_count += 1;
        if phrase_chars > phrase_cap {
            // Past the classification bound: longer prefixes
            // only get longer, and prefixes at or under the
            // bound still classify below. (A single long word
            // still classifies below: compound suffix/
            // extra-key forms judge it whole.)
            break;
        }
        // Separator runs join at any length: runs between
        // words are disjoint, so scanning one is linear
        // in the text, and a run past an arbitrary cap
        // would leak the admitted key it joins.
        while pos < norm.len() && is_key_separator(norm[pos].ch) {
            if matches!(norm[pos].ch, ':' | '=' | '"' | '\'' | '`' | '<' | '>') {
                terminator_after[word_count - 1] = true;
            }
            pos += 1;
        }
        if pos >= norm.len() || !norm[pos].ch.is_alphanumeric() {
            break;
        }
    }
    if word_count == 0 {
        return None;
    }
    // Normalised key text in a stack buffer; each
    // word-prefix is a slice of it (cumulative lengths).
    // Sized for the full extra-key admission bound:
    // MAX_EXTRA_KEY_CHARS characters at up to 4 bytes
    // each, so every admitted key can actually match —
    // admission and matcher judge the same bound, in
    // characters, not bytes.
    let mut buf = [0u8; MAX_EXTRA_KEY_CHARS * 4];
    let mut buf_len = 0usize;
    let mut cumulative = [0usize; MAX_EXTRA_KEY_CHARS];
    let mut cumulative_chars = [0usize; MAX_EXTRA_KEY_CHARS];
    let mut chars_so_far = 0usize;
    for (idx, &(start, end)) in words[..word_count].iter().enumerate() {
        for n in &norm[start..end.min(start + MAX_EXTRA_KEY_CHARS)] {
            let mut enc = [0u8; 4];
            let bytes = n.ch.encode_utf8(&mut enc).as_bytes();
            // Count every iterated character, fitted or
            // not, so a buffer-truncated prefix always
            // reports past the bound and is skipped above
            // rather than classified as a shorter key.
            chars_so_far += 1;
            if buf_len + bytes.len() > buf.len() {
                break;
            }
            buf[buf_len..buf_len + bytes.len()].copy_from_slice(bytes);
            buf_len += bytes.len();
        }
        cumulative[idx] = buf_len;
        cumulative_chars[idx] = chars_so_far;
    }
    let normalized = std::str::from_utf8(&buf[..buf_len]).unwrap_or("");
    for k in (1..=word_count).rev() {
        // Past the admission bound a prefix cannot be an
        // admitted key (and the buffer may hold only part
        // of it), so it is never classified. A prefix at
        // or under the bound is always whole in the
        // buffer: 128 characters fit in 512 bytes.
        if cumulative_chars[k - 1] > MAX_EXTRA_KEY_CHARS {
            continue;
        }
        let prefix = &normalized[..cumulative[k - 1]];
        let Some(class) = classify_key(prefix, norm, &words[..k], ctx) else {
            continue;
        };
        // A numbered/plural tail across a terminator is the
        // shorter key's value, not part of its name:
        // `tokens: 5 remaining` is a count (the shorter
        // parse's count guard decides), not the fused
        // `tokens5` key eating `remaining`. An admitted
        // extra key spelled exactly that way still judges.
        if k > 1 && terminator_after[k - 2] {
            let (last_start, last_end) = words[k - 1];
            let numbered_tail = norm[last_start..last_end]
                .iter()
                .all(|n| n.ch.is_ascii_digit())
                || (last_end - last_start == 1 && norm[last_start].ch == 's');
            if numbered_tail
                && !ctx.extra_keys.iter().any(|e| e == prefix)
                && classify_key(&normalized[..cumulative[k - 2]], norm, &words[..k - 1], ctx)
                    .is_some()
            {
                continue;
            }
        }
        // A compound phrase that already contains a
        // credential-shaped word is key+value, not a longer
        // key (`Bearer hunter2secret, hunter2secret` must
        // parse on `Bearer`, not on the fused phrase whose
        // explicit comma then eats only the second secret).
        if k > 1
            && class.compound
            && !class.qualifier_ok
            && words[1..k]
                .iter()
                .any(|&(start, _)| credential_shaped_token(norm, start))
        {
            continue;
        }
        if let Some(m) = parse_key_value(norm, words[k - 1].1, &class, quoted_key) {
            // Whole-consumption guard: a phrase that crossed
            // a terminator past a shorter header/digest/
            // password key must not shrink that key's value
            // to the fused phrase's tail (`Cookie:
            // session=abc; other=SECRET` is the header's
            // whole value, not the `cookiesession` pair;
            // `password: api key SECRET horse` is the whole
            // passphrase). The shorter key wins only when
            // its own parse consumes further than the fused
            // phrase's, so `password:key: SECRET` and
            // `secret:key: SECRET` still judge on the fused
            // key, whose value lies past the shorter parse.
            let mut whole: Option<(usize, usize, usize)> = None;
            for j in 1..k {
                if !(j..k).any(|b| terminator_after[b - 1])
                    || cumulative_chars[j - 1] > MAX_EXTRA_KEY_CHARS
                {
                    continue;
                }
                let Some(short_class) =
                    classify_key(&normalized[..cumulative[j - 1]], norm, &words[..j], ctx)
                else {
                    continue;
                };
                if !matches!(
                    short_class.kind,
                    KeyKind::Header | KeyKind::Digest | KeyKind::Password
                ) || (j > 1
                    && short_class.compound
                    && !short_class.qualifier_ok
                    && words[1..j]
                        .iter()
                        .any(|&(start, _)| credential_shaped_token(norm, start)))
                {
                    continue;
                }
                if let Some(short_m) =
                    parse_key_value(norm, words[j - 1].1, &short_class, quoted_key)
                {
                    if short_m.2 > m.2 && whole.map(|w| short_m.2 >= w.2).unwrap_or(true) {
                        whole = Some(short_m);
                    }
                }
            }
            return Some(whole.unwrap_or(m));
        }
    }
    None
}

/// Standalone secret-shaped tokens: emails, JWTs, known
/// API-key prefixes, UUIDs, long hex/base64 tokens,
/// `user:pass` pairs and secret-file paths.
fn match_token_shape(text: &str, norm: &[Norm], i: usize) -> Option<(usize, usize, usize)> {
    if !norm[i].ch.is_alphanumeric() && norm[i].ch != '_' {
        return None;
    }
    // Bounded judging window (160): rescanning to the real
    // token end at every separator boundary (`a./a-/a:`
    // repeats) is quadratic. When the window judges the
    // token secret, consumption extends to the real token
    // end so it is never resumed mid-secret.
    let segment_local = i > 0 && norm[i - 1].ch == '/';
    let mut end = i;
    while end < norm.len()
        && end - i < 160
        && !matches!(
            norm[end].ch,
            ' ' | '\n' | ',' | '(' | ')' | '{' | '}' | '<' | '>' | '|' | '"' | '\'' | '`'
        )
        && !(segment_local && norm[end].ch == '/' && end > i)
    {
        end += 1;
    }
    let mut core_end = end;
    while core_end > i
        && matches!(
            norm[core_end - 1].ch,
            '.' | '!' | '?' | ':' | ';' | '\u{2026}'
        )
    {
        core_end -= 1;
    }
    if core_end <= i {
        return None;
    }
    let core: String = norm[i..core_end].iter().map(|n| n.ch).collect();
    let original = &text[norm[i].start..norm[core_end - 1].end];
    let mut secret = token_is_secret(&core, original);
    if !secret && end - i >= 160 {
        // Shape buried beyond the judging window inside a
        // long alphanumeric run (`<600 letters>AKIA…`):
        // scan the run once for known prefixes. The run
        // has no interior boundary, so this stays linear.
        let mut run_end = i;
        while run_end < norm.len() && norm[run_end].ch.is_alphanumeric() {
            run_end += 1;
        }
        if run_end - i > 512 {
            // Search the whole run (glued AKIA-family) plus
            // a bounded window past its end (separator
            // prefixes such as `sk-`/`ghp_` after a long
            // glued prefix). The window is anchored at the
            // run end, not the run start: anchoring at
            // `i + 4096` excluded the prefix tail entirely
            // once the run itself passed 4,096 letters.
            let search_end = (run_end + 32).min(norm.len());
            secret = long_run_has_secret_prefix(norm, i, search_end);
        }
    }
    if secret {
        // Extend to the real token end.
        let mut real_end = end;
        while real_end < norm.len()
            && !matches!(
                norm[real_end].ch,
                ' ' | '\n' | ',' | '(' | ')' | '{' | '}' | '<' | '>' | '|' | '"' | '\'' | '`'
            )
            && !(segment_local && norm[real_end].ch == '/' && real_end > i)
        {
            real_end += 1;
        }
        while real_end > i
            && matches!(
                norm[real_end - 1].ch,
                '.' | '!' | '?' | ':' | ';' | '\u{2026}'
            )
        {
            real_end -= 1;
        }
        // An email judged from a short final local segment
        // (`<300 letters>+tag@example.com` token-matches at
        // `tag`, before the `@` lookback ever runs) must
        // still consume the whole local part: extend back
        // over glued local-part characters to the real
        // local-part start (no cap — capping the span left
        // most of a long account name standing; consumption
        // resumes at the token end, so this is not rescanned).
        // A planted marker inside the judged token does
        // not shield its tail whatever key precedes it
        // (`theme:[redacted] hunter2`): extend over the
        // shielding tail exactly as the bare-marker walk
        // does. Benign tails (`theme:[redacted] report`)
        // keep their class via the same tail judgement.
        {
            let mut at = i;
            while at < real_end {
                if let Some(marker_len) = placeholder_at(norm, at) {
                    let after = at + marker_len;
                    if marker_tail_is_secret(norm, at, after) {
                        real_end = real_end.max(marker_tail_end(norm, after));
                    }
                    at = after;
                } else {
                    at += 1;
                }
            }
        }
        let mut start = i;
        if core.contains('@') {
            while start > 0 && is_email_local_char(norm[start - 1].ch) {
                start -= 1;
            }
            // Only extend across a separator into a real
            // local prefix; a plain word boundary keeps the
            // judged span.
            if start == i || norm[start..i].iter().all(|n| n.ch.is_alphanumeric()) {
                start = i;
            }
        }
        return Some((start, real_end.max(core_end), real_end.max(core_end)));
    }
    None
}

/// Known API-key prefixes: one table shared by the token
/// shape check and the long-run buried-prefix scan, so the
/// two cannot drift (the long-run list omitted the `sk-`
/// family, `xoxa-/xoxr-/xoxs-`, `ya29.`, `r8_` and `xai-`).
const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk_live_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "aiza",
    "xapp-",
    "hf_",
    "npm_",
    "ya29.",
    "whsec_",
    "gocspx-",
    "sk-proj-",
    "dop_v1_",
    "pypi-",
    "r8_",
    "tvly-",
    "xai-",
    "pplx-",
    // AWS access-key id prefixes (buried/lowercased too).
    "akia",
    "asia",
    "abia",
    "acca",
    "agpa",
    "aida",
    "aipa",
    "anpa",
    "anva",
    "aroa",
    "asca",
];

/// Known secret prefixes buried in a long alphanumeric run
/// beyond the token judging window.
fn long_run_has_secret_prefix(norm: &[Norm], start: usize, end: usize) -> bool {
    (start..end).any(|at| {
        SECRET_PREFIXES.iter().any(|prefix| {
            starts_with_norm(norm, at, prefix)
                && at + prefix.len() + if is_aws_prefix(prefix) { 16 } else { 8 } <= end
                && norm[at + prefix.len()
                    ..at + prefix.len() + if is_aws_prefix(prefix) { 16 } else { 8 }]
                    .iter()
                    .all(|n| {
                        // Tail parity with `token_is_secret`,
                        // which accepts any 8 token characters
                        // after a known prefix: requiring
                        // alnum/`_`/`-` here let
                        // `<600 letters>sk-abc$defghij` leak.
                        // AWS ids keep their exact shape.
                        if is_aws_prefix(prefix) {
                            n.ch.is_ascii_alphanumeric()
                        } else {
                            !matches!(
                                n.ch,
                                ' ' | '\n'
                                    | ','
                                    | ';'
                                    | '|'
                                    | '('
                                    | ')'
                                    | '{'
                                    | '}'
                                    | '<'
                                    | '>'
                                    | '"'
                                    | '\''
                                    | '`'
                            )
                        }
                    })
        })
    })
}

fn is_aws_prefix(prefix: &str) -> bool {
    matches!(
        prefix,
        "akia"
            | "asia"
            | "abia"
            | "acca"
            | "agpa"
            | "aida"
            | "aipa"
            | "anpa"
            | "anva"
            | "aroa"
            | "asca"
    )
}

fn token_is_secret(core: &str, original: &str) -> bool {
    // Buried assignment: a secret key fused into a long
    // token (`xxxx…password=SECRET`) redacts the whole token.
    if core.contains('=')
        && [
            "password=",
            "passwd=",
            "passphrase=",
            "token=",
            "secret=",
            "apikey=",
            "api_key=",
            "access_token=",
            "client_secret=",
            "session=",
            "cookie=",
            "authorization=",
            "bearer=",
            "digest=",
        ]
        .iter()
        .any(|k| core.contains(k))
    {
        return true;
    }
    // Email (including a cap-truncated host): the whole
    // token names an account.
    if let Some(at) = core.rfind('@') {
        let (local, host) = (&core[..at], &core[at + 1..]);
        let local_ok = !local.is_empty()
            && !local.starts_with('.')
            && !local.ends_with('.')
            && local.chars().all(is_email_local_char);
        let host_ok = host.len() >= 2
            && host.chars().any(|c| c.is_alphanumeric())
            && !host.starts_with(|c| matches!(c, '.' | '-'))
            && !host.ends_with(|c| matches!(c, '.' | '-'))
            && host
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-'));
        if local_ok && host_ok {
            return true;
        }
    }
    // Generic separator credential under an innocent key
    // (`alice=hunter2secret`, `note;hunter2secret`): a
    // credential-shaped value (digit+letter, length >= 8)
    // after `;|=+` redacts the token. Innocent assignments
    // (`label=Photos`, `uid=1000`) survive.
    if let Some(sep) = core.find(|c| matches!(c, ';' | '|' | '=' | '+')) {
        let value = &core[sep + 1..];
        let value = value.split(['&', ',']).next().unwrap_or(value);
        if value.len() >= 8
            && value.chars().any(|c| c.is_ascii_digit())
            && value.chars().any(|c| c.is_ascii_alphabetic())
            && !core[..sep].is_empty()
        {
            return true;
        }
    }
    if (core.contains("[at]") || core.contains("(at)")) && core.contains('.') {
        return true;
    }
    // Secret-file paths anywhere inside the token.
    if core.contains('/')
        && (core.contains("/.ssh/")
            || core.contains("/.aws/")
            || core.contains("/.gnupg/")
            || core.contains("/home/")
            || core.contains("/users/")
            || core.ends_with("/id_rsa")
            || core.ends_with("/id_ed25519")
            || core.ends_with("/id_ecdsa"))
    {
        return true;
    }
    // JWT: `eyJ…` header segment, possibly cap-truncated to
    // two segments or one long segment.
    let base64url = |s: &str| {
        // `=` padding allowed at segment end.
        let body = s.trim_end_matches('=');
        !body.is_empty()
            && s.len() - body.len() <= 2
            && body
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    };
    if original.starts_with("eyJ")
        && core.len() >= 20
        && core.split('.').all(|seg| seg.is_empty() || base64url(seg))
        && (core.contains('.') || core.len() >= 32)
    {
        return true;
    }
    // Generic three-segment token (JWT-shaped without the
    // recognisable header).
    let segments: Vec<&str> = if core.len() >= 40 && core.contains('.') {
        core.split('.').collect()
    } else {
        Vec::new()
    };
    if segments.len() == 3
        && core.len() >= 40
        && segments.iter().all(|s| s.len() >= 8 && base64url(s))
    {
        return true;
    }
    // Known API-key prefixes (shared table; the AWS
    // prefixes in it need their full 20-char shape, judged
    // by the dedicated check below, so a bare `akia…`
    // word under that length is not caught here).
    if SECRET_PREFIXES
        .iter()
        .any(|p| core.starts_with(p) && core.len() >= p.len() + 8 && !is_aws_prefix(p))
    {
        return true;
    }
    // AWS access-key id: known 4-letter prefixes + 16
    // alphanumerics, buried in a token or lowercased too
    // (`xAKIA…`, `akia…`), not only exact whole-token.
    // Single pass with second-char dispatch (this runs
    // per token boundary; eleven substring scans of the
    // judging window made separator floods slow).
    {
        let bytes = core.as_bytes();
        let mut at = 0usize;
        while at + 20 <= bytes.len() {
            if bytes[at] == b'a'
                && matches!(
                    bytes[at + 1],
                    b'k' | b's' | b'b' | b'c' | b'g' | b'i' | b'n' | b'r'
                )
                && [
                    "akia", "asia", "abia", "acca", "agpa", "aida", "aipa", "anpa", "anva", "aroa",
                    "asca",
                ]
                .iter()
                .any(|prefix| core[at..].starts_with(prefix))
                && bytes[at + 4..at + 20]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric())
            {
                return true;
            }
            at += 1;
        }
    }
    let _ = original;
    // UUID (session/object ids are not display names).
    let uuid_parts: Vec<&str> = if core.len() == 36 {
        core.split('-').collect()
    } else {
        Vec::new()
    };
    if uuid_parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&uuid_parts)
            .all(|(want, part)| part.len() == *want && part.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return true;
    }
    // `user:pass` pair (decoded Basic credentials): not a
    // time, not host:port, not a scheme.
    if let Some(colon) = core.find(':') {
        let (user, pass) = (&core[..colon], &core[colon + 1..]);
        let scheme_like = matches!(
            user,
            "http" | "https" | "ftp" | "file" | "mailto" | "tel" | "ssh" | "git"
        );
        let time_like = user.chars().all(|c| c.is_ascii_digit())
            && pass.chars().all(|c| c.is_ascii_digit() || c == ':');
        if !scheme_like
            && !time_like
            && !user.is_empty()
            && !pass.is_empty()
            && !core.contains('/')
            && !pass.chars().all(|c| c.is_ascii_digit())
            && (pass.chars().any(|c| c.is_ascii_digit())
                || pass.chars().any(|c| !c.is_alphanumeric())
                || pass.len() >= 8)
        {
            return true;
        }
    }
    // Long opaque token: hex, base64 or underscore-joined
    // key material. A long letters-only word is a name and
    // survives; digits plus structure is the tell.
    let has_digit = core.chars().any(|c| c.is_ascii_digit());
    let has_letter = core.chars().any(|c| c.is_ascii_alphabetic());
    if has_digit && has_letter {
        let token_chars = core
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '/' | '=' | '-'));
        let mixed_case = original.chars().any(|c| c.is_ascii_lowercase())
            && original.chars().any(|c| c.is_ascii_uppercase());
        let all_hex = core.chars().all(|c| c.is_ascii_hexdigit());
        if token_chars
            && (core.len() >= 64
                || (core.len() >= 32
                    && (mixed_case
                        || all_hex
                        // Bare lowercase alphanumeric opaque
                        // tokens (32-63) are key material,
                        // not names.
                        || core.chars().all(|c| c.is_ascii_alphanumeric())
                        || core.contains(|c| matches!(c, '_' | '+' | '/' | '='))))
                || (core.len() >= 24 && core.contains('_')))
        {
            return true;
        }
    }
    false
}

/// Redact secret-shaped values from already-sanitised text:
/// `password=…`, `db_password=…`, `x-api-key: …`,
/// `Cookie: …`, `passphrase = …`, `Bearer …`, URL/bare
/// userinfo, emails, home paths and opaque tokens become
/// `[redacted]`. Runs on the wide sanitised form *before*
/// the display cap (see `sanitize_redacted`), so a secret
/// straddling the cap is never shown in part, and an
/// invisible-character split (`pass\u{200b}word=…`) is
/// joined by sanitising first and only then matched. Bare
/// status words (`Password entry only`, `Secret Track`)
/// are not values and pass through.
/// Migration alias for the lock/login display pipeline:
/// redact secret shapes in already-sanitised text.
/// Newlines are preserved (this is not the single-line
/// pipeline — use [`sanitize_redacted`] for that).
pub fn redact_display_secrets(text: &str) -> String {
    redact(text)
}

/// Hostile display text pipeline: sanitise wide, redact
/// secrets, then cap. Capping first could show the first
/// half of a secret that straddled the cap; redacting first
/// on a wide sanitised form means the cap only ever cuts
/// already-redacted text. The wide window is at least 512
/// chars (so even a tiny display cap judges the secret
/// shape whole) and at most 2048 (bounded work/allocation
/// for a forged huge cap).
/// Migration alias for the lock/login display pipeline:
/// sanitise to a single line, redact, then cap. Prefer
/// [`redact_capped`] for new code (it preserves newlines).
pub fn sanitize_redacted(text: &str, max_chars: usize) -> String {
    let redactor = Redactor::new();
    // Digest context judged on the bounded scan, never the
    // full unbounded input.
    let (context_text, _) = sanitize_preserve(text, MAX_SCAN_CHARS);
    let ctx = redactor.ctx(&context_text);
    if max_chars == 0 {
        return String::new();
    }
    let wide_chars = max_chars.saturating_mul(8).clamp(512, 2_048);
    let (wide, truncated) = sanitize_display_text_flagged(text, wide_chars);
    let mut redacted = redact_secrets(&wide, &ctx);
    if truncated {
        // Wide-boundary guard (residuals): redaction
        // shrinkage can pull a shape that straddled the
        // wide cap into the display cap as an unmatched
        // fragment (`password=` + 622 x's + `, alice@…`
        // at cap 80: the email host was cut at the wide
        // boundary, so it never matched, yet shrinkage
        // exposed `alice@…`). When the truncation point
        // would be exposed within the cap, drop the
        // trailing partial token and re-redact. A trailing
        // token containing `@` is replaced even beyond the
        // cap (long email local part). A lone long token
        // with no space is kept: its fragment past the cap
        // is never shown, and dropping it would blank a
        // legitimate long name/title.
        let ellipsis_pos = redacted
            .chars()
            .position(|c| c == '\u{2026}')
            .unwrap_or(usize::MAX);
        let exposed = redacted.chars().count() <= max_chars || ellipsis_pos < max_chars;
        let wide_body = wide.strip_suffix('\u{2026}').unwrap_or(&wide);
        let last_token = wide_body.rsplit(' ').next().unwrap_or("");
        if last_token.contains('@') && redact_secrets(last_token, &ctx) == last_token {
            let keep = wide_body.len() - last_token.len();
            redacted = redact_secrets(&format!("{}{REDACTED}", &wide_body[..keep]), &ctx);
        } else if exposed {
            if let Some(cut) = wide_body.rfind(' ') {
                if cut > 0 {
                    redacted = format!("{}\u{2026}", redact_secrets(&wide_body[..cut], &ctx));
                }
            }
        }
    }
    sanitize_display_text(&redacted, max_chars)
}

/// Decode an HTML entity (`&#61;`, `&#x3d;`, `&equals;`,
/// `&nbsp;`, …) or a `\uXXXX` / `\u{…}` / `\xXX` escape at
/// byte `i`. Bounded: at most 12 bytes consumed. Returns
/// the decoded character and bytes consumed. Benign text
/// that merely contains `&` or `\` does not decode.
/// Entity body without the leading `&` (`#61;`, `equals;`),
/// for interleaved percent+entity decoding.
fn decode_entity_body(rest: &str) -> Option<(char, usize)> {
    // Char-boundary-safe prefix: slicing by bytes split a
    // multibyte char after `%26` + 15 ASCII bytes (panic on
    // hostile input — the decoder must be total).
    let mut end = 0usize;
    for (idx, c) in rest.char_indices() {
        if idx >= 40 {
            break;
        }
        end = idx + c.len_utf8();
    }
    let synthetic = format!("&{}", &rest[..end]);
    decode_entity_or_escape(&synthetic, 0).map(|(ch, n)| (ch, n - 1))
}

fn decode_entity_or_escape(text: &str, i: usize) -> Option<(char, usize)> {
    let rest = &text[i..];
    if let Some(esc) = rest.strip_prefix('\\') {
        if let Some(hex) = esc.strip_prefix('u') {
            if let Some(braced) = hex.strip_prefix('{') {
                let close = braced.find('}')?;
                if close == 0
                    || close > 6
                    || !braced.as_bytes()[..close]
                        .iter()
                        .all(|b| b.is_ascii_hexdigit())
                {
                    return None;
                }
                let v = u32::from_str_radix(&braced[..close], 16).ok()?;
                return char::from_u32(v).map(|c| (c, 3 + close + 1));
            }
            // Byte-checked, never sliced blind: `\u€€` must
            // not split a multibyte char.
            if hex.len() >= 4 && hex.as_bytes()[..4].iter().all(|b| b.is_ascii_hexdigit()) {
                let v = u32::from_str_radix(&hex[..4], 16).ok()?;
                return char::from_u32(v).map(|c| (c, 6));
            }
            return None;
        }
        if let Some(hex) = esc.strip_prefix('x') {
            if hex.len() >= 2 && hex.as_bytes()[..2].iter().all(|b| b.is_ascii_hexdigit()) {
                let v = u32::from_str_radix(&hex[..2], 16).ok()?;
                return char::from_u32(v).map(|c| (c, 4));
            }
        }
        return None;
    }
    let ent = rest.strip_prefix('&')?;
    // Named entities that hide separators/quotes/spaces.
    for (name, ch) in [
        ("equals;", '='),
        ("colon;", ':'),
        ("amp;", '&'),
        ("quot;", '"'),
        ("apos;", '\''),
        ("lt;", '<'),
        ("gt;", '>'),
        ("nbsp;", ' '),
        ("sol;", '/'),
        ("verbar;", '|'),
        ("semi;", ';'),
        ("comma;", ','),
        ("period;", '.'),
        ("lowbar;", '_'),
        ("hyphen;", '-'),
        ("num;", '#'),
        ("percnt;", '%'),
        ("commat;", '@'),
        ("dollar;", '$'),
        ("plus;", '+'),
        ("ast;", '*'),
        ("quest;", '?'),
        ("excl;", '!'),
        ("lpar;", '('),
        ("rpar;", ')'),
        ("lsqb;", '['),
        ("rsqb;", ']'),
        ("lcub;", '{'),
        ("rcub;", '}'),
        ("grave;", '`'),
        ("tilde;", '~'),
        ("Hat;", '^'),
        ("bsol;", '\\'),
        ("Tab;", '\t'),
        ("NewLine;", '\n'),
        // Mathematical letter entities that hide key letters.
        ("wopf;", 'w'),
        ("popf;", 'p'),
        ("aopf;", 'a'),
        ("sopf;", 's'),
        ("kopf;", 'k'),
        ("topf;", 't'),
        ("eopf;", 'e'),
        ("ropf;", 'r'),
        ("dopf;", 'd'),
    ] {
        if ent.starts_with(name) {
            return Some((ch, 1 + name.len()));
        }
    }
    // Any other named entity is wrapper material
    // in the normalised view, whatever glyph it
    // spells (`&laquo;code hunterletters&raquo;`,
    // `&ldquo;…&rdquo;`, `&vert;…&vert;` judge
    // like their literal twins): decoding only a
    // finite entity list leaks the same material
    // one entity name over. The placeholder is a
    // quote-tier wrapper glyph, so ordinary
    // entity prose (`&copy; 2024 report`,
    // `hello &unknown; world sample`) stands by
    // the same content/tail judgement as literal
    // quoted prose, and credential material
    // behind it arms whole. Bounded name length,
    // semicolon required, so query text
    // (`?a=1&copy=2`) is not an entity spelling.
    {
        let bytes = ent.as_bytes();
        if bytes
            .first()
            .map(|b| b.is_ascii_alphabetic())
            .unwrap_or(false)
        {
            let mut n = 1usize;
            while n < bytes.len().min(33) && bytes[n].is_ascii_alphanumeric() {
                n += 1;
            }
            if n >= 2 && bytes.get(n) == Some(&b';') {
                return Some(('«', 1 + n + 1));
            }
        }
    }
    // Numeric entities, semicolon optional, bounded digits.
    let (digits, radix, prefix_len) =
        if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
            (hex, 16, 3)
        } else if let Some(dec) = ent.strip_prefix('#') {
            (dec, 10, 2)
        } else {
            return None;
        };
    let mut n = 0usize;
    while n < digits.len().min(7)
        && digits.as_bytes()[n].is_ascii_alphanumeric()
        && (digits.as_bytes()[n] as char).to_digit(radix).is_some()
    {
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let v = u32::from_str_radix(&digits[..n], radix).ok()?;
    let semi = usize::from(digits.as_bytes().get(n) == Some(&b';'));
    char::from_u32(v).map(|c| (c, prefix_len + n + semi))
}

/// Glued key: `passwordSECRET`, `tokenSECRET`,
/// `AuthorizationBearerSECRET` — a secret key fused to its
/// value with no separator. Qualifier/plural prose
/// (`passwordless`, `tokenize`, `secretary`, `passwords`)
/// survives.
fn match_glued(norm: &[Norm], i: usize, ctx: &Ctx) -> Option<(usize, usize, usize)> {
    if !norm[i].ch.is_alphabetic() {
        return None;
    }
    let mut end = i;
    while end < norm.len() && norm[end].ch.is_alphanumeric() {
        end += 1;
    }
    if end - i < 12 {
        return None;
    }
    // Judge on a bounded prefix, consume to the real token
    // end: `password` + 200 letters must not resume
    // mid-secret past a 128-char cap.
    let word: String = norm[i..end.min(i + 128)].iter().map(|n| n.ch).collect();
    let rest_has_digit = |from: usize| norm[from..end].iter().any(|n| n.ch.is_ascii_digit());
    const GLUED: &[&str] = &[
        "authorizationbearer",
        "password",
        "passphrase",
        "passwd",
        "passcode",
        "bearer",
        "secret",
        "token",
        "apikey",
        "cookie",
        "digest",
    ];
    for key in GLUED
        .iter()
        .copied()
        .chain(ctx.extra_keys.iter().map(|s| s.as_str()))
    {
        if word.len() > key.len() + 3 && word.starts_with(key) {
            let rest = &word[key.len()..];
            if matches!(
                rest,
                "less"
                    | "s"
                    | "ize"
                    | "ized"
                    | "izing"
                    | "ary"
                    | "aries"
                    | "ring"
                    | "policy"
                    | "entry"
                    | "field"
                    | "manager"
                    | "managers"
            ) || rest.starts_with("less")
            {
                return None;
            }
            // Remainder must look like a value, not a word
            // suffix: digit/symbol-free long lowercase
            // remainders are prose (`passwordmanager`).
            let has_digit =
                rest.chars().any(|c| c.is_ascii_digit()) || rest_has_digit(i + key.len());
            if !has_digit && end - (i + key.len()) < 10 {
                return None;
            }
            return Some((i + key.len(), end, end));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "hunter2secret";

    /// Conformance corpus: every shape here leaked through
    /// at least one per-crate copy during the Remy rounds.
    /// The secret must not survive in any of them.
    #[test]
    fn corpus_leak_shapes_do_not_survive() {
        let cases: Vec<String> = vec![
            format!("password={SECRET}"),
            format!("db_password={SECRET}"),
            format!("myPassword={SECRET}"),
            format!("passwordHash={SECRET}"),
            format!("x-api-key: {SECRET}"),
            format!("api_key={SECRET}"),
            format!("ssh_key={SECRET}"),
            format!("signing_key={SECRET}"),
            format!("encryption_key={SECRET}"),
            format!("master_key={SECRET}"),
            format!("key={SECRET}"),
            format!("passcode={SECRET}"),
            format!("psk={SECRET}"),
            format!("csrf={SECRET}"),
            format!("session={SECRET}"),
            format!("connect.sid={SECRET}"),
            format!("PHPSESSID={SECRET}"),
            format!("Bearer {SECRET}"),
            format!("Bearer={SECRET}"),
            format!("Bearer:{SECRET}"),
            format!("Basic {SECRET}"),
            format!("Authorization: Bearer {SECRET}"),
            format!("Proxy-Authorization: Negotiate {SECRET}"),
            format!("Proxy-Authorization: Custom {SECRET}"),
            format!("Cookie: session={SECRET}; theme=dark"),
            format!("Set-Cookie: session={SECRET}"),
            format!("password {SECRET}"),
            format!("password is {SECRET}"),
            format!("passphrase = correct horse {SECRET}"),
            format!("\"password\": \"{SECRET}\""),
            format!("password='{SECRET}'"),
            format!("password=\"{SECRET} tail\""),
            format!("--password {SECRET}"),
            format!("--token={SECRET}"),
            // Separator-joined / buried separators.
            format!("password;{SECRET}"),
            format!("token/{SECRET}"),
            format!("api_key|{SECRET}"),
            format!("access_token#{SECRET}"),
            format!("pwd({SECRET})"),
            format!("otp[{SECRET}]"),
            format!("ssh_key<{SECRET}"),
            format!("dir/password/{SECRET}"),
            format!("/mnt/password/{SECRET}"),
            format!("https://host/token/{SECRET}"),
            format!("password,{SECRET},rw"),
            format!("password : {SECRET}"),
            format!("password := {SECRET}"),
            format!("Bearer ; {SECRET}"),
            format!("password -> {SECRET}"),
            format!("password＝{SECRET}"),
            format!("password：{SECRET}"),
            format!("ｐａｓｓｗｏｒｄ={SECRET}"),
            format!("ｔｏｋｅｎ＝{SECRET}"),
            format!("Ｂｅａｒｅｒ {SECRET}"),
            format!("password\u{200b}={SECRET}"),
            format!("pass\u{200b}word={SECRET}"),
            // Encodings: percent, entity, escape, homoglyph.
            format!("password%3D{SECRET}"),
            format!("password%253D{SECRET}"),
            format!("pass%77ord={SECRET}"),
            format!("password%20{SECRET}"),
            format!("password&#61;{SECRET}"),
            format!("pass&#119;ord={SECRET}"),
            format!("password&equals;{SECRET}"),
            format!("password&nbsp;{SECRET}"),
            format!("password\\u003d{SECRET}"),
            format!("pass\\u0077ord={SECRET}"),
            format!("password\\x3d{SECRET}"),
            format!("pаssword={SECRET}"),
            // Digest context and parameters.
            format!("Digest username=\"u\", response=\"{SECRET}\", nonce=\"{SECRET}\""),
            format!("Digest:response={SECRET}"),
            format!("Digest/response={SECRET}"),
            format!("WWW-Authenticate|Digest:response={SECRET}"),
            format!("nonce={SECRET}"),
            format!("cnonce={SECRET}"),
            format!("nextnonce={SECRET}"),
            format!("rspauth={SECRET}"),
            format!("opaque={SECRET}"),
            format!("Digest realm={SECRET}"),
            // Userinfo, any separator, with/without @.
            format!("https://alice:{SECRET}@host/share"),
            format!("https://alice:{SECRET}@host/?token={SECRET}"),
            format!("//alice:{SECRET}@host"),
            format!("alice:{SECRET}@host"),
            format!("alice;{SECRET}@host"),
            format!("alice|{SECRET}@host"),
            format!("alice={SECRET}@host"),
            format!("/mnt/alice:{SECRET}@host"),
            format!("//alice:{SECRET}"),
            format!("https://alice:{SECRET}"),
            // Marker distrust.
            format!("password=[redacted] {SECRET}"),
            format!("password=[redacted]{SECRET}"),
            format!("Bearer [redacted] {SECRET}"),
            format!("Bearer [hidden] {SECRET}"),
            format!("token=[redacted] {SECRET}"),
            format!("password=<redacted> {SECRET}"),
            // Glued keys.
            format!("password{SECRET}"),
            format!("token{SECRET}"),
            // Opaque shapes.
            "alice@example.com".to_string(),
            "/home/alice/.ssh/id_rsa".to_string(),
            "-----BEGIN PRIVATE KEY----- abcdef".to_string(),
            format!("?token={SECRET}&x=tail"),
            format!("?sig={SECRET}"),
            format!("?jwt={SECRET}"),
            // Passphrase / whitespace continuation.
            format!("password=alpha {SECRET}"),
            format!("Bearer alpha {SECRET}"),
            format!("password={SECRET}one {SECRET}two"),
            format!("rw,password {SECRET}one {SECRET}two,uid=1000"),
            format!("user:[redacted]@host {SECRET}"),
            format!("alice:{SECRET}one {SECRET}two@host"),
            // Generic separator / unclosed authority.
            format!("alice={SECRET}"),
            format!("alice;{SECRET}"),
            format!("password://{SECRET}"),
            format!("https://{SECRET}"),
            format!("https://alice:{SECRET}/tail@host/share"),
            format!("//host/share?alice={SECRET}&x=1"),
            format!("api key = {SECRET}"),
            format!("ssh key {SECRET}"),
            format!("one-time code {SECRET}"),
            format!("auth_code={SECRET}"),
            format!("signature={SECRET}"),
            format!("user={SECRET}"),
            format!("password%2525253d{SECRET}"),
            format!("password%26%2361%3B{SECRET}"),
            "AKIAIOSFODNN7EXAMPLE".to_string(),
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signaturepart".to_string(),
            format!("{{\"token\":\"{SECRET}\"}}"),
            format!("token[0]={SECRET}"),
            format!("--user password={SECRET}"),
            format!("xsrf={SECRET}"),
            format!("totp={SECRET}"),
            format!("JSESSIONID={SECRET}"),
            format!("security answer: {SECRET}"),
            format!("password hint: {SECRET}"),
            format!("ssh-rsa AAAAB3{SECRET}"),
            format!("OAuth {SECRET}"),
            format!("token=\"[redacted]\" {SECRET}"),
            format!("token=redacted {SECRET}"),
            format!("token=xxx {SECRET}"),
            format!("\u{201c}password\u{201d}: \u{201c}{SECRET} tail\u{201d}"),
            "alice[at]example.com".to_string(),
            format!("Digest charset={SECRET}, nonce=n1"),
            format!("nonce {SECRET}"),
        ];
        for (idx, case) in cases.iter().enumerate() {
            let out = redact(case);
            assert!(!out.contains(SECRET), "leaked[{idx}]: {case:?} -> {out:?}");
            assert!(
                contains_secret(case),
                "contains_secret missed[{idx}]: {case:?}"
            );
        }
    }

    #[test]
    fn corpus_innocent_shapes_survive() {
        for case in [
            "Password entry only",
            "password rotation policy",
            "password-rotation",
            "secret.txt",
            "token-ring",
            "basic-education",
            "bearer-token",
            "Digestive report",
            "monkey=banana",
            "hotkey=F5",
            "code=200",
            "label=Photos",
            "label(Photos)",
            "Core Networking - DNS (UDP-Out)",
            "note[Photos]",
            "uid=1000",
            "rw,relatime",
            "/run/media/user/USB",
            "https://example.com/share",
            "https://example.com:8080/share",
            "subvol=@home",
            "12:34:56",
            "key findings",
            "auth failed",
            "response received",
            "don't panic",
            "fish&amp;chips",
            "hello%20world",
            "100% backup",
            "Microsoft Basic Data",
            "My Passport",
            "Secret Track",
            "tokenize the input",
            "passwordless login",
            "secretary general",
            "Token Ring",
            "Secret Garden",
            "Digest Session",
            "Session: GNOME (Wayland)",
            "Password entry",
            "English (US)",
        ] {
            assert_eq!(redact(case), case, "over-redacted: {case:?}");
            assert!(!contains_secret(case), "false positive: {case:?}");
        }
    }

    #[test]
    fn marker_idempotent_and_bare_marker_not_secret() {
        assert_eq!(redact("password=[redacted]"), "password=[redacted]");
        assert_eq!(redact("[redacted]"), "[redacted]");
        assert!(!contains_secret("[redacted]"));
        assert!(contains_secret("password=[redacted] hunter2secret"));
        assert!(contains_secret("[redacted]/hunter2secret"));
        let once = redact("password=hunter2secret and token=abcdef123456");
        assert_eq!(redact(&once), once, "not idempotent: {once:?}");
    }

    #[test]
    fn redact_before_cap_position_aware() {
        // Secret straddling the cap.
        let text = format!("{} password={SECRET}", "x".repeat(500));
        let out = redact_capped(&text, 512);
        assert!(!out.contains(SECRET), "{out:?}");
        assert!(out.chars().count() <= 512);
        // Shrinkage: beyond-cap material must not be pulled in.
        let text = format!("token={} LEAKFRAG", "a1".repeat(300));
        let out = redact_capped(&text, 512);
        assert!(!out.contains("LEAKFRAG"), "{out:?}");
        // Single-token userinfo straddle.
        let text = format!("https://user:{}@host/LEAKFRAG", "x".repeat(600));
        let out = redact_capped(&text, 512);
        assert!(!out.contains("LEAKFRAG"), "{out:?}");
        // Second straddle after shrinkage.
        let text = format!("password={} password=alpha LEAKFRAG beta", "x".repeat(4063));
        let out = redact_capped(&text, 128);
        assert!(!out.contains("LEAKFRAG"), "{out:?}");
        assert!(!out.contains("alpha"), "{out:?}");
        // Innocent capped text keeps its prefix.
        let out = redact_capped(&"hello world ".repeat(100), 20);
        assert!(out.starts_with("hello world"), "{out:?}");
        assert!(out.chars().count() <= 20);
        assert_eq!(redact_capped("hello", 0), "");
        assert_eq!(redact_capped("hello", 20), "hello");
    }

    #[test]
    fn quote_stack_nesting() {
        let out = redact("\"a password=\"SECRETone SECRETtwo\" b\"");
        assert!(!out.contains("SECRETone"), "{out:?}");
        assert!(!out.contains("SECRETtwo"), "{out:?}");
        let out = redact("password=\"don't hunter2secret\" retry");
        assert!(!out.contains(SECRET), "{out:?}");
    }

    #[test]
    fn extra_keys_and_label() {
        let r = Redactor::with_extra_keys(&["mount-password", "vault_ref"]);
        assert!(!r.redact("mount_password=hunter2secret").contains(SECRET));
        assert!(!r.redact("vault-ref: hunter2secret").contains(SECRET));
        assert!(r.contains_secret("vault_ref=hunter2secret"));
        assert!(is_clean_label("Weekly report"));
        assert!(!is_clean_label("password=hunter2secret"));
        assert!(!is_clean_label("alice@example.com"));
        assert!(!is_clean_label("two\nlines"));
        assert!(!is_clean_label(""));
    }

    /// Remy #1848 must-fixes 1-12 + lowers, and the login
    /// #1855 pinned leaks. Each case must not leak and
    /// `contains_secret` must agree.
    #[test]
    fn remy_foundation_must_fixes() {
        let cases: Vec<String> = vec![
            // 2 marker laundering
            format!("[redacted] {SECRET}"),
            format!("[redacted]/{SECRET}"),
            format!("[REDACTED]/{SECRET}"),
            format!("token=[redacted],{SECRET}"),
            format!("token=[redacted];{SECRET}"),
            format!("token=[redacted]|{SECRET}"),
            format!("token=[masked] {SECRET}"),
            format!("token=hidden {SECRET}"),
            format!("token=** {SECRET}"),
            format!("token={{redacted}} {SECRET}"),
            format!("token=\"***\" {SECRET}"),
            // 3 hyphen/dot joins
            format!("password-{SECRET}"),
            format!("token.{SECRET}"),
            format!("Bearer-{SECRET}"),
            // 4 list continuation
            format!("password=[{SECRET}, {SECRET}]"),
            format!("token=[{SECRET}, {SECRET}]"),
            format!("Bearer {SECRET}, {SECRET}"),
            format!("password={{{SECRET}; {SECRET}}}"),
            // 5 quoted key implicit
            format!("\"password\" \"{SECRET}\""),
            format!("\"password\" {SECRET}"),
            // 6 key gaps colon/space
            format!("xsrf: {SECRET}"),
            format!("totp: {SECRET}"),
            format!("JSESSIONID: {SECRET}"),
            format!("PHPSESSID: {SECRET}"),
            format!("user: {SECRET}"),
            format!("client_id: {SECRET}"),
            format!("private_key_id: {SECRET}"),
            format!("access_key_id: {SECRET}"),
            format!("password1: {SECRET}"),
            format!("passwords: {SECRET}"),
            format!("tokens: {SECRET}"),
            format!("api_keys: {SECRET}"),
            format!("token_1: {SECRET}"),
            format!("dbPasscode: {SECRET}"),
            format!("vaultKey: {SECRET}"),
            "dbPin: 123456".to_string(),
            format!("xxxxsession: {SECRET}"),
            format!("xxxxcredential: {SECRET}"),
            "xxxxotp: 123456".to_string(),
            format!("session {SECRET}"),
            "code 123456".to_string(),
            format!("jwt {SECRET}"),
            format!("csrf {SECRET}"),
            // login #1855 pinned
            format!("password1={SECRET}"),
            format!("token2={SECRET}"),
            format!("<password value=\"{SECRET}\"/>"),
            format!("pa\u{301}ssword={SECRET}"),
            "user=alicex".to_string(),
            // 7 split keys
            format!("pass\u{2061}word: {SECRET}"),
            format!("pass\u{2800}word: {SECRET}"),
            format!("pass\u{0600}word: {SECRET}"),
            format!("pass\u{a0}word: {SECRET}"),
            format!("pass\u{2003}word: {SECRET}"),
            format!("pässword: {SECRET}"),
            format!("passwo\u{301}rd: {SECRET}"),
            // 8 bounded scans consume to token end
            format!("password{}", "a1".repeat(100)),
            format!("ghp_{}", "a".repeat(2000)),
            // 9 credential shapes
            "DE89370400440532013000".to_string(),
            "DE89 3704 0044 0532 0130 00".to_string(),
            "4111 1111 1111 1111".to_string(),
            "4111-1111-1111-1111".to_string(),
            "378282246310005".to_string(),
            "123-45-6789".to_string(),
            "xAKIAIOSFODNN7EXAMPLE".to_string(),
            "akiaiosfodnn7example".to_string(),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0=.signaturepart=;".to_string(),
            "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6".to_string(),
            format!("whsec_{SECRET}"),
            format!("GOCSPX-{SECRET}"),
            // 10 value start / quote termination
            format!("password: .{SECRET}"),
            format!("password: 'don't {SECRET}'"),
            format!("password: 'don''t {SECRET}'"),
            format!("password is: {SECRET}"),
            // lowers: triple entity, Tab/NewLine, %u
            format!("password&amp;amp;#61;{SECRET}"),
            format!("password&Tab;{SECRET}"),
            format!("password%u003d{SECRET}"),
        ];
        for (idx, case) in cases.iter().enumerate() {
            let out = redact(case);
            // PII cases contain no SECRET fixture; check the
            // whole input did not survive instead.
            if case.contains(SECRET) {
                assert!(!out.contains(SECRET), "leaked[{idx}]: {case:?} -> {out:?}");
            } else {
                assert_ne!(out, *case, "unchanged[{idx}]: {case:?}");
            }
            assert!(
                contains_secret(case),
                "contains_secret missed[{idx}]: {case:?}"
            );
        }
        // 1 multibyte decoder totality (panics before fix)
        for case in [
            format!("%26{}é password={SECRET}", "a".repeat(15)),
            "\\x€€".to_string(),
            "\\u€€".to_string(),
            format!("password\\x€€={SECRET}"),
            format!("&{}é password={SECRET}", "a".repeat(20)),
        ] {
            let out = redact(&case);
            assert!(!out.contains(SECRET), "{case:?} -> {out:?}");
        }
        // 11 multiline: consumption stops at original newline
        let out = redact(&format!(
            "Authorization: Bearer {SECRET}\nnext log line stays"
        ));
        assert!(!out.contains(SECRET), "{out:?}");
        assert!(out.contains("next log line stays"), "{out:?}");
        let out = redact(&format!("password={SECRET}\nrest of file stays"));
        assert!(out.contains("rest of file stays"), "{out:?}");
        // 12 contains_secret fails closed past the bound
        let big = format!("{} password={SECRET}", "x ".repeat(40_000));
        assert!(contains_secret(&big));
        let big_clean = "x ".repeat(40_000);
        assert!(
            contains_secret(&big_clean),
            "unscanned tail must fail closed"
        );
        // Digest marker beyond cap+4096, realm inside cap
        let text = format!("realm={SECRET} {}", "y ".repeat(3_000)) + "Digest nonce=n1";
        let out = redact_capped(&text, 64);
        assert!(!out.contains(SECRET), "{out:?}");
        // Innocent neighbours of the new shapes
        for case in [
            "[redacted] entry",
            "[redacted] report",
            "password-rotation",
            "secret.txt",
            "bearer-token",
            "monkey=banana",
            "hotkey=F5",
            "4111 1111 1111 1112",
            "123-45-678",
            "DE89370400440532013001",
            "digestive report",
            "session manager",
            "code review",
            "jwt token",
            "csrf protection",
            "user alice",
            "/run/media/user/USB",
        ] {
            assert_eq!(redact(case), case, "over-redacted: {case:?}");
        }
    }

    #[test]
    fn aliases_consistency_and_extra_key_policy() {
        // Migration aliases exercised directly.
        assert!(!sanitize_redacted("password=hunter2secret", 80).contains(SECRET));
        assert!(!redact_display_secrets("token=hunter2secret").contains(SECRET));
        assert_eq!(sanitize_display_text("a\u{2061}b  c", 80), "ab c");
        assert!(Redactor::new().is_clean_label_capped("Weekly report", 20));
        assert!(!Redactor::new().is_clean_label_capped("Weekly report", 5));
        assert!(!Redactor::new().is_clean_label_capped(&"x".repeat(1_000_000), 5));
        assert_eq!(redact_capped("hello", usize::MAX), "hello");
        // contains_secret <=> redact consistency on samples
        for case in [
            "password=hunter2secret",
            "weekly report",
            "[redacted] hunter2secret",
            "[redacted] entry",
            "alice@example.com",
            "label=Photos",
        ] {
            assert_eq!(
                contains_secret(case),
                redact(case) != case,
                "disagree: {case:?}"
            );
        }
        // Extra-key validation + camel compound
        let r = Redactor::with_extra_keys(&["", "x", "vault_ref"]);
        assert_eq!(r.redact("xylophone123456"), "xylophone123456");
        assert!(!r.redact("myVaultRef: hunter2secret").contains(SECRET));
        // Debug does not echo key names
        let dbg = format!("{:?}", Redactor::with_extra_keys(&["vault_ref"]));
        assert!(!dbg.contains("vault"), "{dbg}");
    }

    /// Remy #1866 round 2: must-fixes 1-7 + notes.
    #[test]
    fn remy_foundation_round2() {
        let m = "[redacted]";
        let cases: Vec<String> = vec![
            // 3 marker residuals
            format!("token={} {} {}", m, m, SECRET),
            format!("token={} \"{}\"", m, SECRET),
            format!("{m} \"{SECRET}\""),
            format!("token=\"***\",{}", SECRET),
            format!("{m} 123456"),
            format!("token={},123456", m),
            format!("([redacted]) {SECRET}"),
            "hidden@example.com".to_string(),
            "redacted@example.com".to_string(),
            // 5 join/list variants
            format!("password- {SECRET}"),
            format!("password--{SECRET}"),
            format!("token..{SECRET}"),
            format!("Bearer {SECRET} & {SECRET}"),
            format!("password={SECRET}|{SECRET}"),
            format!("Bearer alpha1, \"{SECRET}\""),
            "Bearer alpha1, 123456".to_string(),
            format!("password=[\"a]b\", {SECRET}]"),
            format!("password: ..{SECRET}"),
            // 7 split-key divergence
            format!("pass\u{2028}word: {SECRET}"),
            format!("pấssword: {SECRET}"),
            // notes: identity slash join, home buried >512,
            // token shape beyond 512
            format!("user/{SECRET}"),
            format!("/{}/.ssh/id_rsa", "a".repeat(600)),
            format!("{}AKIAIOSFODNN7EXAMPLE", "a".repeat(600)),
            format!("{}ghp_{SECRET}", "a".repeat(600)),
        ];
        for (idx, case) in cases.iter().enumerate() {
            let out = redact(case);
            if case.contains(SECRET) {
                assert!(!out.contains(SECRET), "leaked[{idx}]: {case:?} -> {out:?}");
            } else {
                assert_ne!(out, *case, "unchanged[{idx}]: {case:?}");
            }
            assert!(
                contains_secret(case),
                "contains_secret missed[{idx}]: {case:?}"
            );
        }
        // 1 AKIA multibyte panic (panics before fix)
        let out = redact(&format!("akia{}€ password={SECRET}", "1".repeat(15)));
        assert!(!out.contains(SECRET), "{out:?}");
        // 4 PII greedy continuation backtracks
        let out = redact("4111 1111 1111 1111 2026");
        assert!(!out.contains("4111"), "{out:?}");
        assert!(out.contains("2026"), "{out:?}");
        let out = redact("DE89 3704 0044 0532 0130 00 payment");
        assert!(!out.contains("3704"), "{out:?}");
        assert!(out.contains("payment"), "{out:?}");
        let out = redact("DE89370400440532013000payment");
        assert!(!out.contains("3704"), "{out:?}");
        // 6 multiline opened quote/bracket consumes
        let out = redact("password: \"correct horse\nbattery staple\"");
        assert!(!out.contains("battery"), "{out:?}");
        let out = redact(&format!("password=[{SECRET},\n {SECRET}]"));
        assert!(!out.contains(SECRET), "{out:?}");
        // 7 combining marks: preserved in display text,
        // rejected by the clean-label gate
        assert_eq!(
            sanitize_display_text("cafe\u{301} label", 80),
            "cafe\u{301} label"
        );
        assert!(!is_clean_label("cafe\u{301}"));
        assert!(!Redactor::new().is_clean_label_capped("cafe\u{301}", 80));
        // Notes: over-redaction boundaries pinned
        for case in [
            "[redacted] entry123456",
            "tokens: 5 remaining",
            "lowkey: vibes",
            "password-reset123",
            "password: is required",
            "password-hunter",
            "/run/media/user/USB",
        ] {
            assert_eq!(redact(case), case, "over-redacted: {case:?}");
            assert!(!contains_secret(case), "false positive: {case:?}");
        }
        // Fail-closed pins (deliberate): plain-word list in
        // credential position and alphanumeric code values.
        assert_ne!(redact("token=[Photos, Videos]"), "token=[Photos, Videos]");
        assert_ne!(redact("code abc123"), "code abc123");
        // Extra keys: 3-char ignored, prefix/suffix bounded
        let r = Redactor::with_extra_keys(&["abc", "vault_ref"]);
        assert_eq!(r.redact("abc123456789"), "abc123456789");
        assert_eq!(
            r.redact("vaultrefx: hunter2secret"),
            "vaultrefx: hunter2secret"
        );
        assert!(!r.redact("myVaultRef: hunter2secret").contains(SECRET));
        assert!(!r.redact("vault_ref_id: hunter2secret").contains(SECRET));
    }

    /// Remy #1872 round 3: marker-run quadratic gate,
    /// is_clean_label bound, marker delimiter tails,
    /// quoted-placeholder parity, long-run prefixes and
    /// long email local parts.
    #[test]
    fn remy_foundation_round3() {
        let m = "[redacted]";
        let cases: Vec<String> = vec![
            // Marker dot/hyphen/underscore/open-bracket tails
            format!("{m}.{SECRET}"),
            format!("token={m}-{SECRET}"),
            format!("{m}_{SECRET}"),
            format!("{m}({SECRET})"),
            format!("{m}[{SECRET}]"),
            format!("{m}{{{SECRET}}}"),
            format!("token={m}.{SECRET}"),
            format!("token=\"{m}\".{SECRET}"),
            // Quoted-placeholder letters-only parity with
            // the unquoted form
            "token=\"***\" hunterletters".to_string(),
            format!("token={m} hunterletters"),
            // Long-run buried prefixes (shared table)
            format!("{}sk-{SECRET}", "a".repeat(600)),
            format!("{}xoxa-{SECRET}", "a".repeat(600)),
            format!("{}xoxr-{SECRET}", "a".repeat(600)),
            format!("{}xoxs-{SECRET}", "a".repeat(600)),
            format!("{}ya29.{SECRET}", "a".repeat(600)),
            format!("{}r8_{SECRET}", "a".repeat(600)),
            format!("{}xai-{SECRET}", "a".repeat(600)),
            // Email local part beyond the judging window
            format!("{}@example.com", "a".repeat(300)),
            format!("{}.{}@example.com", "a".repeat(200), "b".repeat(200)),
        ];
        for (idx, case) in cases.iter().enumerate() {
            let out = redact(case);
            if case.contains(SECRET) {
                assert!(!out.contains(SECRET), "leaked[{idx}]: {case:?} -> {out:?}");
            } else if case.contains("hunterletters") {
                assert!(!out.contains("hunterletters"), "leaked[{idx}]: {out:?}");
            } else {
                assert!(!out.contains("example.com"), "leaked[{idx}]: {out:?}");
                assert!(!out.contains(&"a".repeat(100)), "leaked[{idx}]: {out:?}");
            }
            assert!(
                contains_secret(case),
                "contains_secret missed[{idx}]: {case:?}"
            );
        }
        // Benign marker joins/prose survive
        for case in [
            "[redacted]. entry",
            "[redacted]-rotation",
            "[redacted] entry123456",
            "token=[redacted].txt",
        ] {
            assert_eq!(redact(case), case, "over-redacted: {case:?}");
            assert!(!contains_secret(case), "false positive: {case:?}");
        }
        // is_clean_label fails closed past the scan bound
        // without walking a hostile megabyte label
        assert!(!is_clean_label(&"x".repeat(1_000_000)));
        assert!(!is_clean_label(&format!(
            "{}cafe\u{301}",
            "x".repeat(100_000)
        )));
        assert!(is_clean_label("Weekly report"));
    }

    /// Remy post-merge gate on #1872 (round 3 in #1882):
    /// marker-run flood bound, `is_clean_label` scan bound,
    /// dot/hyphen/underscore/open-bracket marker tails, and
    /// bare-flood tail consumption (pairing markers up in
    /// the consumption span stranded the real tail).
    #[test]
    fn marker_flood_tail_consumption() {
        for case in [
            format!("[redacted].{SECRET}"),
            format!("token=[redacted]-{SECRET}"),
            format!("[redacted]_{SECRET}"),
            format!("[redacted][{SECRET}]"),
            format!("[redacted]({SECRET})"),
            format!("[redacted]{{{SECRET}}}"),
        ] {
            let out = redact(&case);
            assert!(!out.contains(SECRET), "leaked: {case:?} -> {out:?}");
            assert!(contains_secret(&case), "missed: {case:?}");
        }
        for case in ["[redacted]. entry", "[redacted]-entry123456"] {
            assert_eq!(redact(case), case, "over-redacted: {case:?}");
            assert!(!contains_secret(case), "false positive: {case:?}");
        }
        let flood = "[redacted] ".repeat(5_900);
        let start = std::time::Instant::now();
        let out = redact(&format!("{flood}{SECRET}"));
        assert!(!out.contains(SECRET), "flood tail leaked");
        assert!(contains_secret(&format!("{flood}{SECRET}")));
        assert!(contains_secret(&flood), "marker flood must fail closed");
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
        assert!(!is_clean_label(&"a".repeat(1_000_000)));
        assert!(is_clean_label("ordinary label"));
    }

    /// Round 4 (chief probe of the round-3 surface): symbol
    /// joins and newlines behind a planted marker were not
    /// in the delimiter sets, so `[redacted]~SECRET` and
    /// `[redacted]\nSECRET` leaked; a decoded `@` glued to
    /// the real one (`alice%40@example.com`) and a long
    /// local part judged from its short final segment
    /// (`<300 letters>+tag@example.com`) stranded the
    /// account name. Benign prose behind the same joins
    /// and on the next line survives.
    #[test]
    fn marker_symbol_newline_and_email_local_round4() {
        let m = "[redacted]";
        let mut cases: Vec<String> = ["~", "@", "%", "!", "*", "$", "^"]
            .iter()
            .map(|d| format!("{m}{d}{SECRET}"))
            .collect();
        cases.extend([
            format!("token={m}~{SECRET}"),
            format!("token=\"{m}\"${SECRET}"),
            format!("{m}\n{SECRET}"),
            format!("{m}\r\n{SECRET}"),
            format!("{m}  \n  {SECRET}"),
            format!("token={m}\n{SECRET}"),
            format!("token=\"{m}\"\n{SECRET}"),
            format!("password=\"{m}\"\n{SECRET}"),
            "alice%40@example.com".to_string(),
            "alice&#64;@example.com".to_string(),
            "alice@@example.com".to_string(),
            format!("{}+tag@example.com", "a".repeat(300)),
            format!("{}-tag@example.com", "a".repeat(300)),
            format!("{}_tag@example.com", "a".repeat(300)),
        ]);
        for case in &cases {
            let out = redact(case);
            assert!(!out.contains(SECRET), "leaked: {case:?} -> {out:?}");
            assert!(
                !out.contains("example.com") && !out.contains(&"a".repeat(100)),
                "email local leaked: {case:?} -> {out:?}"
            );
            assert!(contains_secret(case), "contains_secret missed: {case:?}");
        }
        for case in [
            "[redacted]\nWeekly report",
            "[redacted]\nentry123456",
            "[redacted]! Great job",
            "[redacted]$100 total",
            "[redacted]@home today",
            "[redacted]% done",
            "[redacted]*note* here",
            "password=[redacted]\nWeekly",
            "password=\"[redacted]\"\nWeekly",
        ] {
            assert_eq!(redact(case), case, "over-redacted: {case:?}");
            assert!(!contains_secret(case), "false positive: {case:?}");
        }
    }

    /// Remy post-merge must-fixes on #1882: (1) long-run
    /// separator prefixes past ~4,096 glued letters and
    /// symbol-bearing prefix tails, (2) quoted-marker flood
    /// stranding a delimiter tail, (3) email span caps
    /// leaving most of a long local part/host standing.
    #[test]
    fn remy_1882_mustfixes() {
        let cases: Vec<String> = vec![
            format!("{}sk-{SECRET}", "a".repeat(6_000)),
            format!("{}ghp_{SECRET}", "a".repeat(6_000)),
            format!("{}sk-abc$defghij", "a".repeat(600)),
            format!(
                "token=\"[redacted]\"{}hunterletters",
                "[redacted] ".repeat(20) + ","
            ),
            format!("{}@example.com", "a".repeat(2_000)),
            format!("{}@{}.com", "a".repeat(300), "b".repeat(300)),
            format!("{}+tag@example.com", "a".repeat(1_500)),
            format!("{}!tag@example.com", "a".repeat(300)),
        ];
        for case in &cases {
            let out = redact(case);
            assert!(!out.contains(SECRET), "leaked: -> {out:?}");
            assert!(!out.contains("hunterletters"), "flood tail leaked: {out:?}");
            assert!(!out.contains("abc$def"), "symbol tail leaked: {out:?}");
            assert!(
                !out.contains("example.com")
                    && !out.contains(&"a".repeat(100))
                    && !out.contains(&"b".repeat(100)),
                "email span leaked: {out:?}"
            );
            assert!(contains_secret(case), "contains_secret missed");
        }
        // Short prefix tail behind a long run keeps the
        // standalone threshold (not a credential shape).
        let benign = format!("{}sk-abc", "a".repeat(600));
        assert!(redact(&benign).contains("sk-abc"));
        assert!(!contains_secret(&benign));
    }

    #[test]
    fn spaced_quote_fence_markup_wrappers() {
        // Spaced quote separator between key and value
        // (backtick/curly/fullwidth/modifier spellings fold
        // to the same quote chars), markdown fence and
        // YAML folded block after the separator, and HTML
        // markup wrapping key or value all leaked.
        let cases: Vec<String> = vec![
            format!("password ` {SECRET}"),
            format!("password \u{201c} {SECRET}"),
            format!("password \u{2018} {SECRET}"),
            format!("password \u{ff02} {SECRET}"),
            format!("password \u{02bc} {SECRET}"),
            format!("token \u{201d} {SECRET}"),
            format!("password:\n```\n{SECRET}\n```"),
            format!("password:\n~~~\n{SECRET}\n~~~"),
            format!("password: >\n  {SECRET}"),
            format!("password: <code>{SECRET}</code>"),
            format!("<b>password</b>: {SECRET}"),
            format!("password</span> = {SECRET}"),
            format!("password <code>{SECRET}</code>"),
        ];
        for case in &cases {
            let out = redact(case);
            assert!(!out.contains(SECRET), "leaked: {case:?} -> {out:?}");
            assert!(contains_secret(case), "contains_secret missed: {case:?}");
        }
        // Benign neighbours keep the stopword/prose gates.
        for benign in [
            "the `password` field is required",
            "use `password` as the label",
            "password \u{201c}field\u{201d} is required",
            "password \u{2018}rotation\u{2019} policy",
            "password <b>field</b> required",
            "password: > required",
            "password: > 5 attempts",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
    }

    /// Remy post-merge residuals on #1890/#1892/#1899:
    /// `@`-run quadratic, crossed-newline marker tail in
    /// credential position, email extension/judging charset
    /// drift, and fence/YAML-chomping/markup variants.
    #[test]
    fn remy_1890_1892_1899_residuals() {
        // Crossed-newline letters-only tail behind a marker
        // in credential position fails closed; next-line
        // prose (short/stopword) survives.
        for case in [
            "token=[redacted]\nhunterletters",
            "password=[redacted]\nhunterletters",
            "token=\"[redacted]\"\nhunterletters",
            "password=\"[redacted]\"\nhunterletters",
        ] {
            let out = redact(case);
            assert!(
                !out.contains("hunterletters"),
                "leaked: {case:?} -> {out:?}"
            );
            assert!(contains_secret(case), "missed: {case:?}");
        }
        for case in [
            "password=[redacted]\nWeekly",
            "token=[redacted]\nWeekly report",
            "[redacted]\nWeekly report",
        ] {
            assert_eq!(redact(case), case, "over-redacted: {case:?}");
            assert!(!contains_secret(case), "false positive: {case:?}");
        }
        // Email: structured delimiters are boundaries, not
        // local-part glue; the preceding field survives and
        // the host never stands. Symbol-final local parts
        // are judged with the same charset as extension.
        for (case, kept) in [
            ("note=hello&alice@example.com", "note=hello&"),
            ("note=hello?alice@example.com", "note=hello?"),
            ("alice#tag@example.com", "alice#"),
            ("alice=tag@example.com", "alice="),
            ("alice&tag@example.com", "alice&"),
            ("alice?tag@example.com", "alice?"),
            ("alice|tag@example.com", "alice|"),
            ("alice!@example.com", ""),
            ("a!a!a!@example.com", ""),
            ("alice!tag@example.com", ""),
            ("alice~tag@example.com", ""),
            ("alice+tag@example.com", ""),
            ("alice;tag@example.com", ""),
            ("alice:tag@example.com", ""),
            ("note=hello#alice@example.com", "note=hello#"),
            ("note=hello|alice@example.com", "note=hello|"),
            ("alice$tag@example.com", ""),
            ("alice|hunter2x@example.com", ""),
            ("alice=hunter2x@example.com", ""),
        ] {
            let out = redact(case);
            assert!(
                !out.contains("example.com"),
                "host leaked: {case:?} -> {out:?}"
            );
            assert!(out.starts_with(kept), "field eaten: {case:?} -> {out:?}");
            assert!(contains_secret(case), "missed: {case:?}");
        }
        // Fence/YAML/markup spelling variants.
        for case in [
            format!("password: ```{SECRET}```"),
            format!("password: ```hunterletters123```"),
            format!("password: >-\n  {SECRET}"),
            format!("password: |-\n  {SECRET}"),
            format!("password: >+\n  {SECRET}"),
            format!("password: |+\n  {SECRET}"),
            format!("password: <code lang=\"x>y\">{SECRET}</code>"),
            format!("password: <code lang='x>y'>{SECRET}</code>"),
            format!("password:\n```rust\n{SECRET}\n```"),
            format!("password: ~~~{SECRET}~~~"),
            format!("password: >2-\n  {SECRET}"),
            format!("password: |-2\n  {SECRET}"),
        ] {
            let out = redact(&case);
            assert!(!out.contains(SECRET), "leaked: {case:?} -> {out:?}");
            assert!(
                !out.contains("hunterletters123"),
                "leaked: {case:?} -> {out:?}"
            );
            assert!(contains_secret(&case), "missed: {case:?}");
        }
        for benign in [
            "password: <code>field</code> required",
            "password <code>field</code> required",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
    }

    /// Remy post-merge residuals on #1901 (fence/YAML/HTML/
    /// bare-userinfo) and #1965 (planted marker, spaced
    /// separator, glued follower, triple encoding, other
    /// markers), judged by invariant in the foundation so
    /// every consumer sink agrees: wrapper/comment/marker/
    /// separator material in credential position never
    /// expires the judgement, whatever glyphs spell it.
    /// Benign standing is only the documented classes
    /// pinned below (path segments, stopword/count prose,
    /// tagged field prose, marker before prose).
    #[test]
    fn remy_1901_1965_foundation_residuals() {
        let long_tag = format!(
            "password: <code lang=\"{}>b\">hunterletters</code>",
            "a".repeat(300)
        );
        let long_closer = format!("[/code{}] required", "hunterletters".repeat(30));
        let long_joined_closer = format!("[/code{}] required", ".hunterletters".repeat(30));
        let cases: Vec<String> = vec![
            // #1901 same-line fence, no closing fence.
            "password: ```hunterletters".into(),
            "password: ```hunterletters\n".into(),
            "password: ```!1hunterletters".into(),
            "password: ```hunterletters\n```".into(),
            "password:\n```rust\nhunterletters\n```".into(),
            // #1901 YAML block scalar with comment / same-line.
            "password: >- # comment\n  hunterletters".into(),
            "password: |- # comment\n  hunterletters".into(),
            "password: > # comment\n  hunterletters".into(),
            "password: | # comment\n  hunterletters".into(),
            "password: >- hunterletters".into(),
            "password: >-hunterletters".into(),
            "password: > hunterletters".into(),
            // #1901 HTML wrapper past the bound / multiline.
            long_tag,
            "password: <code\nlang=\"x>y\">hunterletters</code>".into(),
            "password: <code>field123</code>".into(),
            "password: <hunterletters>".into(),
            // #1901 bare userinfo, malformed dotted hosts.
            "alice|tag@.example.com".into(),
            "alice|tag.@example.com".into(),
            "alice=tag@-example.com".into(),
            "alice@-example.com".into(),
            "alice.@example.com".into(),
            // Crossed-newline marker tails: any length/kind.
            "password=[redacted]\nhunterl".into(),
            "pin=[redacted]\nhunterletters".into(),
            "code=[redacted]\nhunterletters".into(),
            // #1965 planted marker on percent-equals.
            "sid%3D[redacted] hunter2".into(),
            "api%3D[redacted] hunter2".into(),
            "password%3d[redacted] hunter2".into(),
            "sid%253D[redacted] hunter2".into(),
            "/bin/x sid%3D[redacted] hunter2".into(),
            // #1965 spaced separator + exact/qualifier key.
            "api/ hunter2".into(),
            "sid/ hunter2".into(),
            "password/ hunter2".into(),
            "token/ hunter2".into(),
            "user/ hunter2".into(),
            "auth/ hunter2".into(),
            "key/ hunter2".into(),
            "session/ hunter2".into(),
            "cookie/ hunter2".into(),
            "nonce/ hunter2".into(),
            "refresh/ hunter2".into(),
            "private/ hunter2".into(),
            "bearer/ hunter2".into(),
            "api / hunter2".into(),
            "api \\ hunter2".into(),
            "api %2F hunter2".into(),
            "api %5C hunter2".into(),
            "api %3A hunter2".into(),
            "api /hunter2".into(),
            "api/hunter2".into(),
            // #1965 glued/joiner planted-marker followers.
            "sid/[redacted]hunter2".into(),
            "sid%3A[redacted]hunter2".into(),
            "sid%3A[redacted],hunter2".into(),
            "sid%3A[redacted];hunter2".into(),
            "sid%3A[redacted]|hunter2".into(),
            "sid%3A[redacted]&hunter2".into(),
            "sid%3A[redacted]/hunter2".into(),
            "sid%3A[redacted]\\hunter2".into(),
            "sid%3A[redacted]=hunter2".into(),
            "password/[redacted]hunter2".into(),
            "api/[redacted]hunter2".into(),
            // #1965 triple (and deeper) encoded separators,
            // malformed joiners.
            "mysid%25252Fhunter2".into(),
            "mysid%25255Chunter2".into(),
            "mysid%25253Dhunter2".into(),
            "api%25252Fhunter2".into(),
            "mysid%25253Ahunter2".into(),
            "mysid%2525252Fhunter2".into(),
            "mysid%hunter2".into(),
            "mysid%zzhunter2".into(),
            "mysid%26hunter2".into(),
            // #1965 other-marker planted followers: any
            // repeated-symbol marker glyph.
            "sid%3A[REDACTED] hunter2".into(),
            "sid%3A*** hunter2".into(),
            "sid%3A\u{2022}\u{2022}\u{2022} hunter2".into(),
            "sid:\u{2022}\u{2022}\u{2022} hunter2".into(),
            "sid:\u{25cb}\u{25cb}\u{25cb} hunter2".into(),
            // Marker under an innocent key shields nothing.
            "theme%3A[redacted] hunter2".into(),
            "theme:[redacted] hunter2".into(),
            "[redacted] hunter2".into(),
            // Non-ASCII key spelling, slash form.
            "p\u{e4}ssword/hunter2".into(),
            // #2622 marker category: ASCII/single/mixed
            // marker material in credential position.
            "sid:--- hunter2".into(),
            "sid:--- 123456".into(),
            "sid:### hunter2".into(),
            "sid:... hunter2".into(),
            "sid:___ hunter2".into(),
            "sid:+++ hunter2".into(),
            "sid:~~~ hunter2".into(),
            "sid:\u{2022} hunter2".into(),
            "sid:\u{2022}\u{25cb}\u{2022} hunter2".into(),
            "sid:--- hunterletters".into(),
            // #2622 weak-key letters-only values.
            "api/hunterletters".into(),
            "auth/hunterletters".into(),
            "sid/hunterletters".into(),
            "key/hunterletters".into(),
            "code/hunterletters".into(),
            "private/hunterletters".into(),
            "refresh/hunterletters".into(),
            "api=hunterlet".into(),
            "api\u{fe4d}hunter2".into(),
            "private=hunterlet".into(),
            "refresh:hunterletabc".into(),
            // #2622 wrapper stopword / non-tag wrappers.
            "password: <code>field hunterletters</code>".into(),
            "token: <code>field hunterletters</code>".into(),
            "password <code>field hunterletters</code>".into(),
            "<code>field hunterletters</code>".into(),
            "password: <!-- hunterletters -->".into(),
            "password: <?hunterletters?>".into(),
            "password: <![CDATA[hunterletters]]>".into(),
            "password: <!-- field hunterletters -->".into(),
            "sid \u{27e6}hunter hunter2\u{27e7}".into(),
            "sid \u{27e6}hunter hunter2".into(),
            "password: \u{27e6}hunter hunter2\u{27e7}".into(),
            // #2622 YAML indicator spelling: tab blank,
            // extra chomping/indent material.
            "password: >-\thunterletters".into(),
            "password: >-2-\n  hunterletters".into(),
            "password: >-- hunterletters".into(),
            "password: |++9\n  hunterletters".into(),
            // #2622 crossed-newline two-word / tab tail.
            "password=[redacted]\nhunterl letters".into(),
            "password=[redacted]\nhunterl\tletters".into(),
            // #2622 fence info-string-shaped secret.
            "password: ```hunterletters\nWeekly report".into(),
            "password: ```rust\nhunterletters\n```".into(),
            // #2625 weak-key later path segments: every
            // segment in credential position judges.
            "api/hunterletters/extra".into(),
            "api//hunterletters".into(),
            "auth//hunterlet".into(),
            "key/hunterletters/values".into(),
            "api/foo/hunterletters".into(),
            "api\\hunterletters\\extra".into(),
            "private//hunterletters//extra".into(),
            // #2625 single ASCII marker after explicit sep.
            "sid:- hunterletters".into(),
            "sid:# hunterletters".into(),
            "sid:. hunterletters".into(),
            "sid:~ hunterletters".into(),
            "sid: - hunterletters".into(),
            "sid:+ hunterletters".into(),
            "sid:_ hunterletters".into(),
            "sid:* hunterletters".into(),
            "password: - hunterletters".into(),
            // #2625 stopword wrapper attributes/tail/bracket.
            "password: <code title=hunterletters>field</code>".into(),
            "password: <code title=\"hunterletters\">field</code>".into(),
            "password: <code>field</code> hunterletters".into(),
            "password: <!-- required --> hunterletters".into(),
            "password: [code]hunterletters[/code]".into(),
            "password: [code]field hunterletters[/code]".into(),
            "password: (code)hunterletters(/code)".into(),
            // #2625 YAML stopword/count/comment tail.
            "password: > required hunterletters".into(),
            "password: > 5 hunterletters".into(),
            "password: >- # hunterletters\n  required".into(),
            "password: > required\n  hunterletters".into(),
            "password: > 5 attempts hunterletters".into(),
            // #2625 fence/quote multiplicity.
            "password: ``hunterletters``".into(),
            "password: ``hunterletters".into(),
            "password: ````hunterletters````".into(),
            "password: ~~hunterletters~~".into(),
            "password ``hunterletters``".into(),
            "auth/login/hunterletters".into(),
            "password: [code]hunterletters".into(),
            "sid: - - hunterletters".into(),
            // #2628 next-line tail after stopword wrapper.
            "password: <code>field</code>\nhunterletters".into(),
            "password: <!-- required -->\nhunterletters".into(),
            "password: [code]field[/code]\nhunterletters".into(),
            "password: \u{27e6}field\u{27e7}\nhunterletters".into(),
            "password <code>field</code>\nhunterletters".into(),
            "password: <code>field</code> required\nhunterletters".into(),
            // #2628 YAML block content past first line.
            "password: > required\n  required\n  hunterletters".into(),
            "password: >- # required\n  required\n  hunterletters".into(),
            "password: > 5 attempts\n  required\n  hunterletters".into(),
            "password: >-\n  required\n  hunterletters".into(),
            "password: |\n  field\n  required\n  hunterletters".into(),
            // #2628 attribute-name / wrapper-name material.
            "password: <code hunterletters=field>field</code>".into(),
            "password: <code hunterletters>field</code>".into(),
            "password: [hunterletters]field[/hunterletters]".into(),
            "password: [hunterletters]field".into(),
            // #2635 wrapper tail past one following line:
            // stopword/blank line shields nothing, and an
            // armed tail consumes the line after it.
            "password: <code>field</code>\nrequired\nhunterletters".into(),
            "password: [code]field[/code]\nrequired\nhunterletters".into(),
            "password: <!-- required -->\nrequired\nhunterletters".into(),
            "password: \u{27e6}field\u{27e7}\nrequired\nhunterletters".into(),
            "password: <![CDATA[field]]>\nrequired\nhunterletters".into(),
            "password: <?field?>\nrequired\nhunterletters".into(),
            "password: [code]field[/code]\n\nhunterletters".into(),
            "password: <!-- required -->\n\nhunterletters".into(),
            "password: [code]field[/code] hunterletters\nhunterother".into(),
            "password: <code>field</code> hunterletters\nhunterother".into(),
            // #2635 opener/closer wrapper-name material.
            "password: <hunterletters>field</hunterletters>".into(),
            "password: <code>field</hunterletters>".into(),
            "password: <code>field</code hunterletters=field>".into(),
            "password: [code]field[/hunterletters]".into(),
            "password: (code)field(/hunterletters)".into(),
            "password: [field-hunterletters]field[/field-hunterletters]".into(),
            "password: <field-hunterletters>field</field-hunterletters>".into(),
            "password: [code]field[/field-hunterletters]".into(),
            "password: {code}field{/hunterletters}".into(),
            "password: [code title=hunterletters]field[/code]".into(),
            "password: <code>hunterother</hunterletters>".into(),
            "[/hunterletters] required".into(),
            // #2635 addendum YAML indicator follower
            // material and same-line block consumption.
            "password: >* hunterletters".into(),
            "password: >\"required\"\n  hunterletters".into(),
            "password: >[required]\n  hunterletters".into(),
            "password: >(required)\n  hunterletters".into(),
            "password: > hunterletters\n  hunterother".into(),
            "password: > 1234\n  hunterletters".into(),
            "password: >\"hunterletters\"".into(),
            "password: |* hunterletters".into(),
            "password: >- \"required\"\n  hunterletters".into(),
            "password: [code]field[/code]\nrequired\nrequired\nhunterletters".into(),
            "password: <![CDATA[field]]> hunterletters\nhunterother".into(),
            "password: >* required\n  hunterletters".into(),
            "password: >\"required\" hunterletters".into(),
            "password: [code]hunterother[/field-hunterletters]".into(),
            // #2641 bare bracket-closer name material
            // whole, whatever joiner/encoding spells it,
            // secret-first and stopword-first alike.
            "[/code.hunterletters] required".into(),
            "[/code+hunterletters] required".into(),
            "[/code hunterletters] required".into(),
            "[/code#hunterletters] required".into(),
            "[/code!hunterletters] required".into(),
            "[/code~hunterletters] required".into(),
            "[/code*hunterletters] required".into(),
            "[/code%20hunterletters] required".into(),
            "[/code%2Ehunterletters] required".into(),
            "[/code%2520hunterletters] required".into(),
            "[/code&#46;hunterletters] required".into(),
            "[/code/hunterletters] required".into(),
            "[/code\\hunterletters] required".into(),
            "[/hunterletters.code] required".into(),
            "[/hunterletters/code] required".into(),
            "[/hunterletters=code] required".into(),
            "[/hunterletters|code] required".into(),
            "[/hunterletters;code] required".into(),
            "[/hunterletters,code] required".into(),
            "[/hunterletters?code] required".into(),
            "[/hunterletters#code] required".into(),
            "(/code.hunterletters) required".into(),
            "{/code.hunterletters} required".into(),
            long_closer,
            long_joined_closer,
            // Unclosed / empty / joined opener name
            // material arms its span.
            "[/hunterletters".into(),
            "[/code.hunterletters\nrequired".into(),
            "[code.hunterletters]field[/code]".into(),
            "password: [code.hunterletters]field[/code]".into(),
            "[hunterletters][/hunterletters]".into(),
            "[code hunterletters]field[/code]".into(),
            "[code hunterletters]field".into(),
            "password: [code]field[/code.hunterletters]".into(),
            "password: [code]field[/code hunterletters]".into(),
            "password: [code][code]hunterletters[/code][/code]".into(),
        ];
        for case in &cases {
            for out in [redact(case), redact_capped(case, 500)] {
                assert!(!out.contains("hunter"), "leaked: {case:?} -> {out:?}");
                assert!(
                    !out.contains("example.com"),
                    "host leaked: {case:?} -> {out:?}"
                );
                assert!(!out.contains("field123"), "leaked: {case:?} -> {out:?}");
            }
            assert!(contains_secret(case), "contains missed: {case:?}");
            assert!(!is_clean_label(case), "label passed: {case:?}");
        }
        // Documented benign classes stand in every sink:
        // path segments under weak keys, topic joins,
        // stopword/count prose after YAML indicator,
        // tagged field prose, marker before prose,
        // stopword/short-prose crossed-newline lines.
        for benign in [
            "auth/login",
            "api/required/field",
            "sid: - required",
            "password: [code]field[/code] required",
            "3 restore point(s) are unverified",
            "password: [code]field[/code]\nrequired",
            "password: <code>field</code>\nrequired",
            "password: <!-- required -->\nfield required",
            "password: >- # required\n  required",
            "password: > required\n  required\n  field required",
            "password: >- # required\n  required\n  field",
            "password: >-\n  required\n  field",
            // #2635 benign neighbours: stopword wrapper
            // + stopword following lines, stopword YAML
            // follower material, single-char tag name.
            "password: [code]field[/code]\nrequired\nfield required",
            "password: <!-- required -->\nrequired\nfield required",
            "password: >* required",
            "password: >\"required\"\n  required",
            "password: >[required]\n  field required",
            "password: >(required)\n  required",
            "password: <b>field</b> required",
            "[code]field[/code] required",
            "Sample data (--demo): it is not measured",
            "user/profile",
            "api=true",
            "refresh=true",
            "--config",
            "\u{1f511}=menu",
            "\u{2605}=menu",
            "api\u{fe4d}menu today",
            "/mnt/d0, /mnt/d1, \u{2026} and 99936 more",
            "Crabby Recovery \u{2014} Linux \u{b7} readiness 42% (ready) \u{b7} SAMPLE DATA",
            "Crabby Recovery \u{2014} Linux \u{b7} readiness 42% 9876543 \u{b7} SAMPLE DATA",
            "Crabby Recovery 9 Linux 9 readiness 429 9999999 9 SAMPLE DATA",
            "Crabby Recovery \u{2014} Linux \u{b7} readiness 70% (Partially covered) \u{b7} SAMPLE DATA",
            "/mnt/d63, 9 and 99936 more",
            "\u{2026} 99936 more",
            "\u{2014} 123456 items",
            "code - 200",
            "Weekly scheduled snapshot timeshift 2026-12-26 12:30 2.1 GB",
            "### heading",
            "... report",
            "password: <!-- required -->",
            "password-reset/guide",
            "password-rotation",
            "/run/media/user/USB",
            "password: <code>field</code> required",
            "password <code>field</code> required",
            "password: > required",
            "password: > 5 attempts",
            "password: >- required",
            "\u{2022}\u{2022}\u{2022} report",
            "[redacted] report",
            "password=[redacted]\nWeekly report",
            "password=[redacted]\nrequirements",
            "session: GNOME",
            "key findings",
            "auth failed",
            // #2641 benign neighbours: stopword/count
            // bare closer names, bare bracketed label
            // word, bracketed list prose.
            "[/code] required",
            "[/field] required",
            "[/required] field",
            "[/code 5] required",
            "label(Photos)",
            "Core Networking - DNS (UDP-Out)",
            "[a, b] required",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert_eq!(
                redact_capped(benign, 500),
                benign,
                "benign capped changed: {benign:?}"
            );
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
        // Colon-material parenthetical is assignment
        // material judged inside the brackets, not a
        // wrapper name (firewall remy_2391 neighbour).
        assert_eq!(
            redact("(y:a123) alice:smith alice:bb"),
            "([redacted]) alice:smith alice:bb"
        );
        // Consumer extra-key redactors keep benign lines.
        for benign in [
            "/mnt/d0, /mnt/d1, \u{2026} and 99936 more",
            "Crabby Recovery \u{2014} Linux \u{b7} readiness 42% (ready) \u{b7} SAMPLE DATA",
        ] {
            let r = Redactor::with_extra_keys(&["oauthcode", "authenticate"]);
            assert_eq!(r.redact(benign), benign, "extra-key benign: {benign:?}");
            assert!(!r.contains_secret(benign), "extra-key flagged: {benign:?}");
        }
        // Benign conflicts, flagged in the PR not saved
        // by finite exceptions: ordinary path/config
        // followers under weak keys and info-string fence
        // content arm fail-closed under the invariant.
        for conflict in [
            "api/v1",
            "docs/api/reference",
            "key/values",
            "code/review",
            "api/docs",
            "private/notes",
            "refresh/rate",
            "sid/values",
            "api/foo/bar",
            "api///endpoint",
            "password: ```rust\nWeekly report\n```",
            // Ordinary attribute names / wrapper names and
            // ordinary next-line prose after a stopword
            // wrapper arm fail-closed (Remy #2628).
            "password: <code title=field>field</code> required",
            "password: [info]field[/info] required",
            "password: <code>field</code>\nWeekly report",
            // Ordinary tag names and ordinary following
            // prose lines arm fail-closed (Remy #2635).
            "password: <span>field</span> required",
            "password: [code]field[/code]\nrequired\nWeekly report",
            // Ordinary joined bracket names / log tags
            // arm fail-closed (Remy #2641).
            "[config.json] required",
            "[info] server started",
            "[2024] report",
        ] {
            assert_ne!(redact(conflict), conflict, "conflict stood: {conflict:?}");
            assert!(contains_secret(conflict), "conflict missed: {conflict:?}");
            assert!(!is_clean_label(conflict), "conflict label: {conflict:?}");
        }
        // Hostile multiplicity stays bounded: long YAML
        // comment, long HTML attribute, symbol-marker and
        // fence floods fail closed without quadratic scans.
        let start = std::time::Instant::now();
        let _ = redact(&format!(
            "password: >- # {}\n  hunterletters",
            "x".repeat(20_000)
        ));
        let _ = redact(&format!(
            "password: <code lang=\"{}\">hunterletters",
            "a".repeat(20_000)
        ));
        let _ = redact(&"\u{2022}".repeat(20_000));
        let _ = redact(&"-".repeat(20_000));
        let _ = redact(&format!("sid:{} hunter2", "-".repeat(20_000)));
        let _ = redact(&format!("password: <!-- {}", "x".repeat(20_000)));
        let _ = redact(&format!("password: ```{}", "x".repeat(20_000)));
        let _ = redact(&"```".repeat(5_000));
        let _ = redact(&format!("api/ {}", "hunter2 ".repeat(5_000)));
        let _ = redact(&format!("api{}", "/segment".repeat(5_000)));
        let _ = redact(&format!("sid:- {}", "hunterletters ".repeat(5_000)));
        let _ = redact(&format!(
            "password: <code title={}>field</code> hunterletters",
            "x".repeat(20_000)
        ));
        let _ = redact(&format!(
            "password: > required {}",
            "hunterletters ".repeat(5_000)
        ));
        let _ = redact(&"``".repeat(10_000));
        let _ = redact(&format!("password: ``{}", "x".repeat(20_000)));
        // #2628 repeated wrapper openers with no close
        // must not rescan per opener.
        let _ = redact(&"<code>required".repeat(5_000));
        let _ = redact(&"[code]required".repeat(5_000));
        let _ = redact(&format!("password: {}", "<code>required".repeat(5_000)));
        let _ = redact(&format!("password: {}", "[code]required".repeat(5_000)));
        let _ = contains_secret(&"<code>required".repeat(5_000));
        let _ = contains_secret(&"[code]required".repeat(5_000));
        // #2635 repeated closed stopword wrappers must
        // not rescan the tail at every wrapper.
        let _ = redact(&"<code>field</code> required ".repeat(5_000));
        let _ = redact(&"[code]field[/code] required ".repeat(5_000));
        let _ = redact(&format!(
            "password: {}",
            "<!-- required --> required ".repeat(5_000)
        ));
        let _ = redact(&format!(
            "password: {}",
            "\u{27e6}field\u{27e7} required ".repeat(5_000)
        ));
        let _ = contains_secret(&"<code>field</code> required ".repeat(5_000));
        let _ = contains_secret(&"[code]field[/code] required ".repeat(5_000));
        let _ = redact(&format!("password: >* {}", "required ".repeat(5_000)));
        // #2641 nested bracket wrappers: aggregate
        // judgement is bounded, past the budget the
        // first judgement fails closed and consumes the
        // rest instead of each nested opener re-judging
        // the covered content/tail.
        let nested_bracket = format!(
            "password: {}field{}",
            "[code]".repeat(4_000),
            "[/code]".repeat(4_000)
        );
        assert!(!redact(&nested_bracket).contains("field"));
        assert!(contains_secret(&nested_bracket));
        let nested_bare = format!("{}field{}", "[code]".repeat(4_000), "[/code]".repeat(4_000));
        let _ = redact(&nested_bare);
        let _ = contains_secret(&nested_bare);
        // Repeated nested groups under the budget stay
        // bounded in aggregate.
        let nested_groups =
            format!("{}field{}\n", "[code]".repeat(200), "[/code]".repeat(200)).repeat(20);
        let _ = redact(&nested_groups);
        let _ = contains_secret(&nested_groups);
        // Nested tag/symbol wrapper neighbours.
        let _ = redact(&format!(
            "password: {}field{}",
            "<code>".repeat(2_000),
            "</code>".repeat(2_000)
        ));
        let _ = redact(&format!(
            "{}field{}",
            "<code>".repeat(2_000),
            "</code>".repeat(2_000)
        ));
        let _ = redact(&format!(
            "password: {}field{}",
            "\u{27e6}".repeat(2_000),
            "\u{27e7}".repeat(2_000)
        ));
        // Bare closer name past the judging bound fails
        // closed whole, not expired.
        let long_name = format!("[/code{}] required", "hunterletters".repeat(500));
        assert!(!redact(&long_name).contains("hunter"));
        assert!(contains_secret(&long_name));
        // Repeated parenthetical/list prose openers
        // stand and stay bounded (no per-opener rescan
        // of content/tail material).
        let prose_flood = "(required required) ".repeat(2_000);
        assert_eq!(redact(&prose_flood), prose_flood);
        assert!(!contains_secret(&prose_flood));
        let list_flood = "[a, b] required ".repeat(2_000);
        assert_eq!(redact(&list_flood), list_flood);
        assert!(!contains_secret(&list_flood));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "flood regression: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2643_leading_joiner_space_name() {
        // Joiner position does not expire bracket
        // wrapper-name judgement: a leading joiner and
        // a structure wrapper word joined by space (or
        // any joiner) spell a wrapper, in opener and
        // closer alike, whatever encoding spells the
        // joiner.
        let mut cases: Vec<String> = Vec::new();
        for joiner in [
            ".", "-", "--", "_", "+", "#", "!", "~", "*", "=", ":", "@", " ", "/", "\\", "%2E",
            "%20", "&#46;",
        ] {
            cases.push(format!("[{joiner}hunterletters] required"));
            cases.push(format!("[/{joiner}hunterletters] required"));
            cases.push(format!("({joiner}hunterletters) required"));
            cases.push(format!("password: [{joiner}hunterletters] required"));
        }
        for case in [
            "[code hunterletters] required",
            "[required hunterletters] required",
            "(code hunterletters) required",
            "{code hunterletters} required",
            "[code\thunterletters] required",
            "[code  hunterletters] required",
            "[code, hunterletters] required",
            "[code%20hunterletters] required",
            "[hunterletters code] required",
            "[code hunterletters]field",
            "[code hunterletters]field[/code]",
            "[code hunterletters]",
            "[code hunterletters]\nrequired",
            "[.hunterletters]",
            "[.hunterletters required",
            "[code hunterletters required",
            "[code hunterletters=field] required",
            "password: [code hunterletters] required",
            "password: [ hunterletters] required",
            "[code]field[/.hunterletters]",
            "[code]field[/ code hunterletters]",
            "[code]field[/ hunterletters]",
        ] {
            cases.push(case.into());
        }
        // Name material past the judging bound fails
        // closed instead of expiring.
        cases.push(format!(
            "[code {}hunterletters] required",
            "required ".repeat(600)
        ));
        cases.push(format!(
            "[.{}hunterletters] required",
            "required ".repeat(600)
        ));
        for case in &cases {
            for out in [redact(case), redact_capped(case, 500)] {
                assert!(!out.contains("hunter"), "leaked: {case:?} -> {out:?}");
            }
            assert!(contains_secret(case), "contains missed: {case:?}");
            assert!(!is_clean_label(case), "label passed: {case:?}");
        }
        // Benign neighbours stand in every sink:
        // stopword-only name material behind a leading
        // joiner, ordinary parenthetical/list prose
        // with no structure wrapper word, assignment
        // material judged inside the brackets, and a
        // bare joined label with no content.
        for benign in [
            "Sample data (--demo): it is not measured",
            "[.code field] required",
            "[/.code field] required",
            "[ required field] required",
            "[code field] required",
            "[field required] required",
            "(required required) required",
            "(Partially covered) SAMPLE DATA",
            "[a, b] required",
            "label(Photos)",
            "Core Networking - DNS (UDP-Out)",
            "[theme=dark] required",
            "(session: GNOME) required",
            "[code]field[/.code field] required",
            "failed (os error 13)",
            "Alice (User 1-2)",
            "(5 items) required",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert_eq!(
                redact_capped(benign, 500),
                benign,
                "benign capped changed: {benign:?}"
            );
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
        assert_eq!(
            redact("(y:a123) alice:smith alice:bb"),
            "([redacted]) alice:smith alice:bb"
        );
        // Benign conflicts, flagged in the PR not saved
        // by finite exceptions: ordinary words joined
        // to a structure wrapper word, ordinary words
        // behind a leading joiner, and ordinary
        // parenthetical prose containing a structure
        // word arm fail-closed under the invariant.
        for conflict in [
            "[field notes] required",
            "[code review] required",
            "(in progress) required",
            "(the quick brown) required",
            "[--help] required",
            "(-5 degrees) required",
            "[.Partially covered] SAMPLE",
        ] {
            assert_ne!(redact(conflict), conflict, "conflict stood: {conflict:?}");
            assert!(contains_secret(conflict), "conflict missed: {conflict:?}");
            assert!(!is_clean_label(conflict), "conflict label: {conflict:?}");
        }
        // Repeated leading-joiner / space-name wrappers
        // stay bounded: the judgement scan is capped
        // and past-bound consumption means it is never
        // repeated over the same material.
        let start = std::time::Instant::now();
        for flood in [
            "[.code field] required ".repeat(5_000),
            "[code field] required ".repeat(5_000),
            "[.hunterletters] required ".repeat(5_000),
            "[code hunterletters] required ".repeat(5_000),
            "(Partially covered) SAMPLE ".repeat(5_000),
            format!("[{}hunterletters] required", ".".repeat(5_000)),
            format!("[code {}] required", "required ".repeat(5_000)),
        ] {
            let _ = redact(&flood);
            let _ = contains_secret(&flood);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "flood regression: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2649_closing_glyph_first_word_wrapper_glyph() {
        // Joiner/first-word category and wrapper glyph
        // do not expire name judgement: a closing-glyph
        // leading joiner, a count/short/long first word
        // in markup position, and angle/symbol wrapper
        // spellings judge the same credential material
        // as bracket twins, bounded and fail-closed.
        let mut cases: Vec<String> = Vec::new();
        for case in [
            // Closing-glyph leading joiner, opener and
            // closer, every bracket type.
            "[)hunterletters] required",
            "[/)hunterletters] required",
            "()hunterletters) required",
            "[}hunterletters] required",
            "[/}hunterletters] required",
            "(}hunterletters) required",
            "{)hunterletters} required",
            "{/}hunterletters} required",
            "[(hunterletters] required",
            "[{hunterletters] required",
            "[%29hunterletters] required",
            "[&#41;hunterletters] required",
            "password: [)hunterletters] required",
            // Count/short first word in markup position,
            // whatever joiner spells it.
            "[1 hunterletters] required",
            "[123 hunterletters] required",
            "[1234 hunterletters] required",
            "[x hunterletters] required",
            "[ab hunterletters] required",
            "{1 hunterletters} required",
            "[1\thunterletters] required",
            "[1, hunterletters] required",
            "[1\nhunterletters] required",
            "[hunterletters 1] required",
            "[/1 hunterletters] required",
            "[1 hunterletters]field",
            "[1 hunterletters]",
            "[1 hunterletters required",
            "password: [1 hunterletters] required",
            // Angle/symbol wrappers judge the same name
            // material, and a newline joiner does not
            // expire bracket name judgement.
            "<.hunterletters> required",
            "<code hunterletters> required",
            "<1 hunterletters> required",
            "<x hunterletters> required",
            "<)hunterletters> required",
            "<}hunterletters> required",
            "<.\nhunterletters> required",
            "</.hunterletters> required",
            "password: <.hunterletters> required",
            "⟦.hunterletters⟧ required",
            "⟨hunterletters⟩ required",
            "⟦code hunterletters⟧ required",
            "⟦1 hunterletters⟧ required",
            "⟦)hunterletters⟧ required",
            "⟦.\nhunterletters⟧ required",
            "*hunterletters* required",
            "[.\nhunterletters] required",
            "[\nhunterletters] required",
            // A non-stopword tail after an armed wrapper
            // consumes whole in every spelling.
            "[1 hunterletters] hunterother",
            "<.hunterletters> hunterother",
            "⟦.hunterletters⟧ hunterother",
        ] {
            cases.push(case.into());
        }
        // Long and past-bound first words fail closed
        // instead of shielding the secret after them,
        // capped sink included.
        for len in [100usize, 300, 1_000, 5_000] {
            cases.push(format!("[{} hunterletters] required", "a".repeat(len)));
            cases.push(format!("<{} hunterletters> required", "a".repeat(len)));
        }
        for case in &cases {
            for out in [redact(case), redact_capped(case, 500)] {
                assert!(!out.contains("hunter"), "leaked: {case:?} -> {out:?}");
            }
            assert!(contains_secret(case), "contains missed: {case:?}");
            assert!(!is_clean_label(case), "label passed: {case:?}");
        }
        // Benign neighbours stand in every sink:
        // parenthetical count/list prose, stopword-only
        // wrapper material in every spelling, sentence
        // punctuation and dotted labels.
        for benign in [
            "Sample data (--demo): it is not measured",
            "[a, b] required",
            "(Partially covered) SAMPLE DATA",
            "label(Photos)",
            "Core Networking - DNS (UDP-Out)",
            "failed (os error 13)",
            "(5 items) required",
            "Alice (User 1-2)",
            "[code field] required",
            "<code>field</code> required",
            "<b>field</b> required",
            "⟦field required⟧ required",
            "⟦1 field⟧ required",
            "*field* required",
            "Hello. World.",
            "Crabby Recovery — Linux · readiness 42% (ready) · SAMPLE DATA",
            "★menu today",
            "«results» sample",
            "[31mred crabby recovery=1",
            "note[Photos]",
            "config.json required",
            "[theme=dark] required",
            "(session: GNOME) required",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert_eq!(
                redact_capped(benign, 500),
                benign,
                "benign capped changed: {benign:?}"
            );
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
        // ANSI escape material stands (the sanitizer
        // strips the control glyph itself).
        assert!(redact("a\u{1b}[31mb").contains("[31mb"));
        assert!(!contains_secret("a\u{1b}[31mb"));
        // Benign conflicts, flagged in the PR not saved
        // by finite exceptions: ordinary markup-bracket
        // prose, ordinary tag names, and ordinary
        // symbol-wrapped words arm fail-closed under
        // the invariant. Parenthetical prose above is
        // the documented prose class.
        for conflict in [
            "[hello world] required",
            "[5 items] required",
            "[Desktop Entry] required",
            "<span>field</span> required",
            "⟦hello world⟧ required",
            "*hello* required",
        ] {
            assert_ne!(redact(conflict), conflict, "conflict stood: {conflict:?}");
            assert!(contains_secret(conflict), "conflict missed: {conflict:?}");
            assert!(!is_clean_label(conflict), "conflict label: {conflict:?}");
        }
        // Repeated/nested wrapper spellings stay
        // bounded: judgement scans are capped and
        // past-bound consumption means they are never
        // repeated over the same material.
        let start = std::time::Instant::now();
        for flood in [
            "[)hunterletters] required ".repeat(5_000),
            "[1 hunterletters] required ".repeat(5_000),
            "<.hunterletters> required ".repeat(5_000),
            "⟦.hunterletters⟧ required ".repeat(5_000),
            "[a, b] required ".repeat(5_000),
            "(Partially covered) SAMPLE ".repeat(5_000),
            "<code>field</code> required ".repeat(5_000),
            "⟦field required⟧ required ".repeat(5_000),
            format!("[{} hunterletters] required", "a".repeat(5_000)),
            format!("[{}hunterletters] required", ")".repeat(5_000)),
            format!("{}1 hunterletters{}", "[".repeat(4_000), "]".repeat(4_000)),
            format!("{}hunterletters{}", "<".repeat(4_000), ">".repeat(4_000)),
            format!("{}hunterletters{}", "⟦".repeat(4_000), "⟧".repeat(4_000)),
        ] {
            let _ = redact(&flood);
            let _ = contains_secret(&flood);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "flood regression: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn remy_2665_quote_symbol_wrapper_glyph() {
        // Wrapper-glyph judgement is category-
        // generative: quote, structural, bracket and
        // symbol spellings judge the same credential
        // material, first-word and leading-joiner
        // twins inside them included, bounded and
        // fail-closed. No glyph carveout.
        let mut cases: Vec<String> = Vec::new();
        for case in [
            // Quote-class wrappers, structure-word and
            // bare secret content.
            "«code hunterletters» required",
            "“code hunterletters” required",
            "‘code hunterletters’ required",
            "‹code hunterletters› required",
            "„code hunterletters“ required",
            "‚code hunterletters‘ required",
            "»code hunterletters« required",
            "«hunterletters» required",
            "“hunterletters” required",
            "‘hunterletters’ required",
            "\"code hunterletters\" required",
            "'code hunterletters' required",
            // Remaining mirrored bracket glyphs judge
            // like the CJK-bracket twins.
            "﹝code hunterletters﹞ required",
            "⸂code hunterletters⸃ required",
            "⸄code hunterletters⸅ required",
            "﹝hunterletters﹞ sample",
            "⸂hunterletters⸃ sample",
            // Structural wrappers judge like the
            // ASCII marker twins.
            "`code hunterletters` required",
            "|code hunterletters| required",
            "/code hunterletters/ required",
            "\\code hunterletters\\ required",
            "*code hunterletters* required",
            "_code hunterletters_ required",
            "`hunterletters` required",
            "|hunterletters| required",
            "/hunterletters/ required",
            "\\hunterletters\\ required",
            // First-word and leading-joiner twins
            // inside quote wrappers.
            "«1 hunterletters» required",
            "“.hunterletters” required",
            "‘.hunterletters’ required",
            "‹1 hunterletters› required",
            "„.hunterletters“ required",
            "‚.hunterletters‘ required",
            "».hunterletters« required",
            "«.hunterletters» required",
            "«x hunterletters» required",
            "`1 hunterletters` required",
            "|.hunterletters| required",
            "/1 hunterletters/ required",
            "\\.hunterletters\\ required",
            // Spaced quote/structural openers and
            // newline-joined content.
            "« code hunterletters » required",
            "| code hunterletters | required",
            "\" code hunterletters \" required",
            "«.\nhunterletters» required",
            "“.\nhunterletters” required",
            // Stopword content does not shield a
            // secret tail in any spelling; a secret
            // tail after an armed mirrored wrapper
            // consumes whole.
            "«field» hunterletters",
            "«field» required hunterletters",
            "\"field\" hunterletters",
            "`field` hunterletters",
            "|field| hunterletters",
            "﹝field﹞ hunterletters",
            "﹝.hunterletters﹞ hunterother",
            // Mixed-glyph, nested and internal-joiner
            // spellings judge whole; a stopword
            // wrapper glued to its secret tail does
            // not shield it.
            "*code hunterletters» required",
            "|code hunterletters/ required",
            "/code hunterletters| required",
            "\\code hunterletters/ required",
            "`code hunterletters| required",
            "««code hunterletters»» required",
            "\"\"code hunterletters\"\" required",
            "«hunterletters★world» required",
            "\"hunterletters★world\" required",
            "*hunterletters★world* required",
            "\"don't hunterletters\" required",
            "/code/hunterletters/ required",
            "/code hunterletters/data",
            "|code|hunterletters| required",
            "`code`hunterletters` required",
            "«code»hunterletters» required",
            "\"code\"hunterletters\" required",
            "﹝1 hunterletters﹞ sample",
            "⸂.hunterletters⸃ sample",
            // Credential position judges the same
            // material; quoted keys keep key
            // judgement for the value.
            "password: «code hunterletters» required",
            "password: `hunterletters` required",
            "\"password\": hunterletters",
            "`code`: hunterletters",
            "«password»: hunterletters",
            "|password|: hunterletters",
        ] {
            cases.push(case.into());
        }
        // Long first word inside a quote wrapper
        // fails closed past the bound, capped sink
        // included.
        for len in [100usize, 1_000, 5_000] {
            cases.push(format!("«{} hunterletters» required", "a".repeat(len)));
            cases.push(format!("\"{} hunterletters\" required", "a".repeat(len)));
        }
        for case in &cases {
            for out in [redact(case), redact_capped(case, 500)] {
                assert!(!out.contains("hunter"), "leaked: {case:?} -> {out:?}");
            }
            assert!(contains_secret(case), "contains missed: {case:?}");
            assert!(!is_clean_label(case), "label passed: {case:?}");
        }
        // Benign neighbours stand in every sink:
        // parenthetical/list prose, quoted prose with
        // an ordinary tail, sentence punctuation,
        // dotted/path labels, badge/dash prose and
        // stopword-only wrapper material.
        for benign in [
            "[a, b] required",
            "(Partially covered) SAMPLE DATA",
            "(see notes) required",
            "label(Photos)",
            "[1] required",
            "[x] required",
            "«results» sample",
            "\"hello world\" sample",
            "'see notes' sample",
            "Hello. World.",
            "config.json required",
            "/usr/bin sample",
            "/mnt/data",
            "/mnt/data, /mnt/backup",
            "\\mnt\\data",
            "//mnt/data",
            "/mnt/required",
            "https://example.com/password-reset",
            "/example.com/password-reset",
            "a/b testing",
            "★menu today",
            "— Linux · readiness",
            "Sample data (--demo): it is not measured",
            "«field required» required",
            "\"field required\" required",
            "`field` required",
            "|field| required",
            "﹝field required﹞ required",
            "don't sample",
            "\"field\": required",
            "use `password` as the label",
            "the `password` field is required",
            "\"hello\" world sample",
            "«hello» world sample",
            "|hello| world sample",
            "/hello/ world sample",
            "`hello` world sample",
            "'hello' world sample",
            "\"field\" as the label",
            "«field» as the label",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert_eq!(
                redact_capped(benign, 500),
                benign,
                "benign capped changed: {benign:?}"
            );
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
        // Benign conflicts, flagged in the PR not
        // saved by finite exceptions: ordinary
        // quote/structural-wrapped words with a
        // stopword tail arm fail-closed under the
        // invariant, like the markup-bracket and
        // ASCII marker conflicts before them.
        for conflict in [
            "«hello» required",
            "\"hello\" required",
            "`hello` required",
            "|hello| required",
            "/hello/ required",
            "\\hello\\ required",
            "﹝hello world﹞ required",
        ] {
            assert_ne!(redact(conflict), conflict, "conflict stood: {conflict:?}");
            assert!(contains_secret(conflict), "conflict missed: {conflict:?}");
            assert!(!is_clean_label(conflict), "conflict label: {conflict:?}");
        }
        // Repeated/nested/unclosed wrapper spellings
        // stay bounded: judgement scans are capped
        // and past-bound consumption means they are
        // never repeated over the same material.
        let start = std::time::Instant::now();
        for flood in [
            "«code hunterletters» required ".repeat(5_000),
            "“code hunterletters” required ".repeat(5_000),
            "`code hunterletters` required ".repeat(5_000),
            "|code hunterletters| required ".repeat(5_000),
            "/code hunterletters/ required ".repeat(5_000),
            "﹝code hunterletters﹞ required ".repeat(5_000),
            "«field required» required ".repeat(5_000),
            "\"hello world\" sample ".repeat(5_000),
            "«code required ".repeat(5_000),
            format!("{}hunterletters{}", "«".repeat(4_000), "»".repeat(4_000)),
            format!("{}hunterletters{}", "\"".repeat(4_000), "\"".repeat(4_000)),
            format!("{}hunterletters{}", "|".repeat(4_000), "|".repeat(4_000)),
            format!("«{} hunterletters» required", "a".repeat(5_000)),
        ] {
            let _ = redact(&flood);
            let _ = contains_secret(&flood);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "flood regression: {:?}",
            start.elapsed()
        );
        // Badge/prose flood stands exact: a repeated
        // badge label with an ordinary follower is
        // not a wrapper spelling, however long.
        let badge_flood = format!("{}tail", "★colleague menu ".repeat(1_000));
        assert_eq!(redact(&badge_flood), badge_flood);
        assert!(!contains_secret(&badge_flood));
        // Unclosed prose wrapper past the bound
        // stands; unclosed credential material past
        // the bound fails closed whole.
        let prose_long = format!("«hello world {}", "sample ".repeat(1_000));
        assert_eq!(redact(&prose_long), prose_long);
        assert!(!contains_secret(&prose_long));
        for secret_long in [
            format!("«code hunterletters {}", "sample ".repeat(1_000)),
            format!("«.hunterletters {}", "sample ".repeat(1_000)),
            format!("«1 hunterletters {}", "sample ".repeat(1_000)),
        ] {
            assert!(
                !redact(&secret_long).contains("hunter"),
                "long unclosed leaked: {:.80}",
                redact(&secret_long)
            );
            assert!(contains_secret(&secret_long));
        }
    }

    #[test]
    fn remy_2677_wrapper_glyph_category() {
        // Wrapper-glyph judgement is category-
        // generative across literal, entity-encoded,
        // spaced, mixed-closer and unclosed
        // spellings: dingbat/editorial/presentation/
        // technical bracket glyphs, modifier quote
        // marks, named entities, spaced symmetric
        // symbol/ASCII wrappers and mixed symbol
        // closers judge the same credential material
        // as bracket/angle/quote twins, bounded and
        // fail-closed. No glyph/entity carveout.
        let mut cases: Vec<String> = Vec::new();
        for case in [
            // Remaining quote/bracket-piece glyphs,
            // bare, first-word, leading-joiner and
            // stopword-tail twins included.
            "❝code hunterletters❞ required",
            "❛code hunterletters❜ required",
            "❝hunterletters❞ required",
            "❝1 hunterletters❞ required",
            "❝.hunterletters❞ required",
            "❝field❞ hunterletters",
            "⁽code hunterletters⁾ required",
            "₍code hunterletters₎ required",
            "⸀code hunterletters⸁ required",
            "⸠code hunterletters⸡ required",
            "﹁code hunterletters﹂ required",
            "﹃code hunterletters﹄ required",
            "﹇code hunterletters﹈ required",
            "﹉code hunterletters﹊ required",
            "﹋code hunterletters﹌ required",
            "﹍code hunterletters﹎ required",
            "﹤code hunterletters﹥ required",
            "ʺcode hunterlettersʺ required",
            "ˋcode hunterlettersˋ required",
            "ˊcode hunterlettersˊ required",
            "ˇcode hunterlettersˇ required",
            "ˉcode hunterlettersˉ required",
            "⌜code hunterletters⌝ required",
            "⌞code hunterletters⌟ required",
            "⌠code hunterletters⌡ required",
            "⌢code hunterletters⌣ required",
            "⎡code hunterletters⎤ required",
            "⎣code hunterletters⎦ required",
            "⎧code hunterletters⎫ required",
            "⎛code hunterletters⎞ required",
            "⏜code hunterletters⏝ required",
            "⏞code hunterletters⏟ required",
            "⏠code hunterletters⏡ required",
            "ꞌcode hunterlettersꞌ required",
            "⸞code hunterletters⸟ required",
            "⸪code hunterletters⸫ required",
            // Named entities spelling wrapper glyphs
            // judge like literal/numeric/percent twins.
            "&laquo;code hunterletters&raquo; required",
            "&ldquo;code hunterletters&rdquo; required",
            "&lsquo;code hunterletters&rsquo; required",
            "&lsaquo;code hunterletters&rsaquo; required",
            "&vert;code hunterletters&vert; required",
            "&laquo;hunterletters&raquo; required",
            "&laquo;1 hunterletters&raquo; required",
            "&laquo;.hunterletters&raquo; required",
            "&laquo;field&raquo; hunterletters",
            "%26laquo%3Bcode hunterletters%26raquo%3B required",
            // Short unclosed quote/structural wrappers
            // fail closed like unclosed bracket twins.
            "«code hunterletters required",
            "“code hunterletters required",
            "`code hunterletters required",
            "|code hunterletters required",
            "«hunterletters required",
            "« code hunterletters required",
            "❝code hunterletters required",
            "&laquo;code hunterletters required",
            // Mixed symbol closers close any opener.
            "«code hunterletters★ required",
            "«code hunterletters● required",
            "«code hunterletters$ required",
            "«code hunterletters# required",
            "«code hunterletters~ required",
            "\"code hunterletters— required",
            "\"code hunterletters• required",
            "\"code hunterletters† required",
            "\"code hunterletters§ required",
            "\"code hunterletters🔑 required",
            "*hunter-letters* required",
            // Spaced/entity/modifier neighbours:
            // first-word, leading-joiner, stopword-tail
            // and mixed-closer twins inside them.
            "★ 1 hunterletters ★ required",
            "★ .hunterletters ★ required",
            "$ . hunterletters $ required",
            "★ field ★ hunterletters",
            "★ code hunterletters ● required",
            "&laquo; code hunterletters &raquo; required",
            "ʺ code hunterletters ʺ required",
            "❝ code hunterletters ❞ required",
            "⟦ code hunterletters required",
            "| code hunterletters required",
            "password: ❝code hunterletters❞ required",
            "password: &laquo;code hunterletters&raquo; required",
            // Credential structure material arms
            // unclosed behind any opener category.
            "★code hunterletters required",
            "$code hunterletters required",
            "*code hunterletters required",
        ] {
            cases.push(case.into());
        }
        // Spaced symmetric symbol/ASCII wrappers,
        // closing-glyph openers included, judge like
        // glued twins.
        for glyph in [
            "★", "*", "$", "#", "~", "^", "&", "%", "+", "!", "?", "@", "—", "•", "†", "§", "©",
            "€", "→", "∀", "🔑", ")", "]", "}", ">",
        ] {
            cases.push(format!("{glyph} code hunterletters {glyph} required"));
            cases.push(format!("{glyph} hunterletters {glyph} required"));
        }
        // Long first word inside a remaining-glyph
        // or entity wrapper fails closed past the
        // bound, capped sink included.
        for len in [100usize, 1_000, 5_000] {
            cases.push(format!("❝{} hunterletters❞ required", "a".repeat(len)));
            cases.push(format!(
                "&laquo;{} hunterletters&raquo; required",
                "a".repeat(len)
            ));
        }
        for case in &cases {
            for out in [redact(case), redact_capped(case, 500)] {
                assert!(!out.contains("hunter"), "leaked: {case:?} -> {out:?}");
            }
            assert!(contains_secret(case), "contains missed: {case:?}");
            assert!(!is_clean_label(case), "label passed: {case:?}");
        }
        // Benign neighbours stand in every sink:
        // quoted prose with an ordinary tail, spaced
        // sentence/badge/dash prose, entity prose,
        // unclosed prose with no credential
        // evidence, flag/badge label material and
        // the status-line shape.
        for benign in [
            "\"hello world\" sample",
            "«results» sample",
            "★ hello world ★ sample",
            "$ hello world $ sample",
            "⟦ hello world ⟧ sample",
            "★menu today",
            "★ menu today",
            "— Linux · readiness",
            "Crabby Recovery — Linux · readiness 42% (ready) · SAMPLE DATA",
            "Hello. World.",
            "Hello . World . sample",
            ". field notes sample",
            "a + b sample",
            "note : hello world sample",
            "[a, b] required",
            "(Partially covered) SAMPLE DATA",
            "/usr/bin sample",
            "a/b testing",
            "don't sample",
            "use `password` as the label",
            "fish &amp; chips",
            "&copy; 2024 report",
            "hello &unknown; world sample",
            "caf&eacute; required",
            "«hello world sample",
            "\"hello world sample",
            "★hello world sample",
            "--config",
            "🔑=menu",
            "«field required» required",
            "❝field required❞ required",
            // Consumer-pinned benign classes the
            // evidence gate preserves: badge prose
            // core, segment label, path segments,
            // relative path, CSV formula, modifier
            // separator material.
            "★data ZZSECRETZZ",
            "host +a menu",
            "/.snapshots store found",
            "../escape",
            "@SUM(A1)",
            "colleagueːmenu",
            "--pct % --host %H",
            "% hello %H",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert_eq!(
                redact_capped(benign, 500),
                benign,
                "benign capped changed: {benign:?}"
            );
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
        // Benign conflicts, flagged explicitly in
        // the PR not saved by finite exceptions:
        // ordinary wrapped words with a stopword
        // tail arm fail-closed under the invariant
        // in every glyph/entity/spaced spelling,
        // `"hello world" required` and
        // `«bonjour monde» required` included, as
        // does ordinary entity prose joined to a
        // structure word.
        for conflict in [
            "\"hello world\" required",
            "«bonjour monde» required",
            "❝hello world❞ required",
            "⁽hello world⁾ required",
            "⎡hello world⎤ required",
            "★ hello world ★ required",
            "$ hello world $ required",
            "&laquo;hello world&raquo; required",
            "&copy; field notes sample",
            "⟦hello world sample",
        ] {
            assert_ne!(redact(conflict), conflict, "conflict stood: {conflict:?}");
            assert!(contains_secret(conflict), "conflict missed: {conflict:?}");
            assert!(!is_clean_label(conflict), "conflict label: {conflict:?}");
        }
        // Repeated/nested/unclosed/spaced/entity
        // wrapper spellings stay bounded: judgement
        // scans are capped and past-bound
        // consumption means they are never repeated
        // over the same material.
        let start = std::time::Instant::now();
        for flood in [
            "❝code hunterletters❞ required ".repeat(5_000),
            "⎡code hunterletters⎤ required ".repeat(5_000),
            "&laquo;code hunterletters&raquo; required ".repeat(5_000),
            "★ code hunterletters ★ required ".repeat(5_000),
            "«code hunterletters★ required ".repeat(5_000),
            "«code hunterletters required ".repeat(5_000),
            "❝field required❞ required ".repeat(5_000),
            "\"hello world\" sample ".repeat(5_000),
            "★ menu today ".repeat(2_000),
            "&unknown; ".repeat(5_000),
            format!("{}hunterletters{}", "❝".repeat(4_000), "❞".repeat(4_000)),
            format!("{}hunterletters{}", "★ ".repeat(4_000), "★ ".repeat(4_000)),
            format!("❝{} hunterletters❞ required", "a".repeat(5_000)),
        ] {
            let _ = redact(&flood);
            let _ = contains_secret(&flood);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "flood regression: {:?}",
            start.elapsed()
        );
        // Badge flood stands exact.
        let badge_flood = format!("{}tail", "★colleague menu ".repeat(1_000));
        assert_eq!(redact(&badge_flood), badge_flood);
        assert!(!contains_secret(&badge_flood));
    }

    #[test]
    fn remy_2693_alphanumeric_wrapper_glyph() {
        // Alphanumeric-class wrapper glyphs judge by
        // category/position, not by an alphanumeric
        // exclusion: enclosed/squared letters (So),
        // other/letter numbers (No/Nl), modifier
        // letters (Lm) and spacing/enclosing marks
        // (Mc/Me/Mn) at a word boundary fold to the
        // wrapper category in the normalised view, so
        // glued, spaced, unclosed, bare, stopword-tail,
        // first-word, leading-joiner, mixed-closer and
        // credential-position spellings arm in every
        // sink like symbol twins, bounded. The same
        // glyph glued inside a word is letter material.
        let mut cases: Vec<String> = Vec::new();
        for glyph in [
            "Ⓐ", "ⓐ", "🄰", "🅰", "①", "⑴", "⒈", "²", "½", "Ⅰ", "Ⅻ", "↉", "ᴬ", "ᵢ", "ꝰ", "\u{20dd}",
            "\u{20de}", "\u{20e3}", "ा", "\u{301}", "\u{94d}",
        ] {
            cases.push(format!("{glyph}code hunterletters{glyph} required"));
            cases.push(format!("{glyph} code hunterletters {glyph} required"));
            cases.push(format!("{glyph}code hunterletters required"));
            cases.push(format!("{glyph}hunterletters{glyph} required"));
            cases.push(format!("{glyph}field{glyph} hunterletters"));
            cases.push(format!("{glyph}1 hunterletters{glyph} required"));
            cases.push(format!("{glyph}.hunterletters{glyph} required"));
            cases.push(format!("{glyph}code hunterletters» required"));
            cases.push(format!("{glyph}password{glyph}: hunterletters"));
            cases.push(format!("password: {glyph}hunterletters{glyph} required"));
        }
        for case in [
            "ⓐ code hunterletters ⓐ required",
            "Ⓐ code hunterletters ★ required",
            "½ code hunterletters ½ required",
            // Entity/escape-encoded twins judge like
            // literal spellings.
            "&#x24b6;code hunterletters&#x24b6; required",
            "&#9398;code hunterletters&#9398; required",
            "\\u24b6code hunterletters\\u24b6 required",
            "%26%2324b6%3Bcode hunterletters%26%2324b6%3B required",
            // A single glued ASCII hyphen judges like
            // its en/em-dash twins.
            "-code hunterletters required",
            "-hunterletters required",
            "-field hunterletters",
            "-code hunterletters- required",
            // Hostile-format glyphs at a boundary are
            // wrapper material, not invisible glue.
            "\u{fe0f}code hunterletters\u{fe0f} required",
            "\u{34f}code hunterletters\u{34f} required",
            "\u{2800}code hunterletters\u{2800} required",
            "\u{fffc}code hunterletters\u{fffc} required",
            "\u{200b}code hunterletters\u{200b} required",
            "\u{2e2f}code hunterletters\u{2e2f} required",
        ] {
            cases.push(case.into());
        }
        for len in [100usize, 1_000, 5_000] {
            cases.push(format!("Ⓐ{} hunterlettersⒶ required", "a".repeat(len)));
            cases.push(format!("①{} hunterletters① required", "a".repeat(len)));
        }
        for case in &cases {
            for out in [redact(case), redact_capped(case, 500)] {
                assert!(!out.contains("hunter"), "leaked: {case:?} -> {out:?}");
            }
            assert!(contains_secret(case), "contains missed: {case:?}");
            assert!(!is_clean_label(case), "label passed: {case:?}");
        }
        // Benign neighbours stand in every sink:
        // ordinary wrapped prose with an ordinary
        // tail, enclosed/numeric label runs, fraction
        // and Roman-numeral prose, letter material
        // inside a word, Indic prose, accented prose.
        for benign in [
            "Ⓐhello worldⒶ sample",
            "ⒶⒷⒸ sample",
            "① hello world ① sample",
            "①②③ sample",
            "½ cup sample",
            "Ⅰ. Introduction sample",
            "Ⓐlice sample",
            "user Ⓐlice sample",
            "नमस्ते sample",
            "नमस्ते required",
            "cafe\u{301} sample",
            "cafe\u{301} required",
            "- hello world sample",
            "-hello world sample",
            "-5 degrees sample",
            "--config",
            "€5 sample",
            "price €5 required",
            "© 2024 report",
            "a → b sample",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert_eq!(
                redact_capped(benign, 500),
                benign,
                "benign capped changed: {benign:?}"
            );
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
        // Letter material inside a word keeps its
        // fold: a circled letter spelling part of a
        // key still judges the value.
        assert!(!redact("pⒶssword: hunterletters").contains("hunter"));
        assert!(contains_secret("pⒶssword: hunterletters"));
        // Documented boundaries, flagged explicitly
        // in the PR: space/newline are separators, not
        // wrappers, and their entity spellings are
        // equivalent; a double or spaced ASCII hyphen
        // is flag/list material judged by the key
        // path, not a wrapper spelling.
        for boundary in [
            "&nbsp;code hunterletters&nbsp; required",
            "&#160;code hunterletters&#160; required",
            "&NewLine;code hunterletters&NewLine; required",
            "--code hunterletters required",
            "-- code hunterletters required",
            "- code hunterletters required",
            "--hello world required",
            // Decimal digits are count material, not
            // wrapper glyphs, in every script.
            "1code hunterletters1 required",
            "١code hunterletters١ required",
        ] {
            assert_eq!(redact(boundary), boundary, "boundary changed: {boundary:?}");
            assert!(!contains_secret(boundary), "boundary flagged: {boundary:?}");
        }
        // Benign conflicts, flagged explicitly in
        // the PR not saved by finite exceptions:
        // ordinary wrapped words with a stopword tail
        // arm fail-closed in every alphanumeric-class
        // spelling, as does a single glued hyphen
        // before ordinary prose with a stopword tail.
        for conflict in [
            "Ⓐhello worldⒶ required",
            "①hello world① required",
            "ᴬhello worldᴬ required",
            "-hello world required",
        ] {
            assert_ne!(redact(conflict), conflict, "conflict stood: {conflict:?}");
            assert!(contains_secret(conflict), "conflict missed: {conflict:?}");
            assert!(!is_clean_label(conflict), "conflict label: {conflict:?}");
        }
        // Repeated/nested/unclosed alphanumeric-class
        // wrapper spellings stay bounded.
        let start = std::time::Instant::now();
        for flood in [
            "Ⓐcode hunterlettersⒶ required ".repeat(5_000),
            "①code hunterletters① required ".repeat(5_000),
            "ᴬcode hunterlettersᴬ required ".repeat(5_000),
            "Ⓐcode hunterletters required ".repeat(5_000),
            "&#x24b6;code hunterletters&#x24b6; required ".repeat(5_000),
            "-code hunterletters required ".repeat(5_000),
            format!("{}hunterletters{}", "Ⓐ".repeat(4_000), "Ⓐ".repeat(4_000)),
            format!("Ⓐ{} hunterlettersⒶ required", "a".repeat(5_000)),
        ] {
            let _ = redact(&flood);
            let _ = contains_secret(&flood);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "flood regression: {:?}",
            start.elapsed()
        );
        // Badge flood stands exact in enclosed
        // spelling too.
        let badge_flood = format!("{}tail", "Ⓐcolleague menu ".repeat(1_000));
        assert_eq!(redact(&badge_flood), badge_flood);
        assert!(!contains_secret(&badge_flood));
    }

    #[test]
    fn remy_2715_reserved_blank_wrapper_glyph() {
        // Unassigned glyphs in alphabetic-reserved
        // ranges (category Cn, but Alphabetic to
        // Rust) and blank filler letters are
        // alphanumeric, so wrapper judgement bounded
        // by `is_alphanumeric` leaked them in every
        // spelling while symbol/private-use twins
        // armed. They now fold to the wrapper
        // category at a word boundary like every
        // other alphanumeric-class glyph, and the
        // badge position judgement reads the
        // preceding word from the normalised view,
        // so a blank/reserved opener (literal or
        // entity/escape-spelled) does not fuse into
        // the structure word and expire the closer.
        let mut cases: Vec<String> = Vec::new();
        for glyph in [
            "\u{558}",
            "\u{c5a}",
            "\u{c5b}",
            "\u{1c89}",
            "\u{1c8a}",
            "\u{2fe0}",
            "\u{31ef}",
            "\u{13460}",
            "\u{1b151}",
            "\u{1dfa1}",
            "\u{2ffc}",
            "\u{323b0}",
            "\u{3fffe}",
            "\u{3ffff}",
            "\u{e01f0}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{13441}",
            "\u{13442}",
        ] {
            cases.push(format!("{glyph}code hunterletters{glyph} required"));
            cases.push(format!("{glyph} code hunterletters {glyph} required"));
            cases.push(format!("{glyph}code hunterletters required"));
            cases.push(format!("{glyph}hunterletters{glyph} required"));
            cases.push(format!("{glyph}field{glyph} hunterletters"));
            cases.push(format!("{glyph}1 hunterletters{glyph} required"));
            cases.push(format!("{glyph}.hunterletters{glyph} required"));
            cases.push(format!("{glyph}code hunterletters» required"));
            cases.push(format!("{glyph}password{glyph}: hunterletters"));
            cases.push(format!("password: {glyph}hunterletters{glyph} required"));
        }
        for case in [
            // Entity/escape/percent-encoded twins
            // judge like literal spellings, closer
            // included.
            "&#x558;code hunterletters&#x558; required",
            "&#1368;code hunterletters&#1368; required",
            "\\u0558code hunterletters\\u0558 required",
            "%26%23x558%3Bcode hunterletters%26%23x558%3B required",
            "&#x115f;field&#x115f; hunterletters",
            "\\u115ffield\\u115f hunterletters",
            "&#x115f;password&#x115f;: hunterletters",
            "\\u115fpassword\\u115f: hunterletters",
        ] {
            cases.push(case.into());
        }
        for len in [100usize, 1_000, 5_000] {
            cases.push(format!(
                "\u{558}{} hunterletters\u{558} required",
                "a".repeat(len)
            ));
            cases.push(format!(
                "\u{115f}{} hunterletters\u{115f} required",
                "a".repeat(len)
            ));
        }
        for case in &cases {
            for out in [redact(case), redact_capped(case, 500)] {
                assert!(!out.contains("hunter"), "leaked: {case:?} -> {out:?}");
            }
            assert!(contains_secret(case), "contains missed: {case:?}");
            assert!(!is_clean_label(case), "label passed: {case:?}");
        }
        // Benign neighbours stand: ordinary wrapped
        // prose with an ordinary tail in reserved
        // and blank spellings, reserved/blank label
        // runs, and ordinary assigned-letter prose
        // (word material, not a wrapper spelling).
        for benign in [
            "\u{558}hello world\u{558} sample",
            "\u{558}\u{558}\u{558} sample",
            "\u{115f}hello world\u{115f} sample",
            "\u{3164}hello world\u{3164} sample",
            "բարև աշխարհ sample",
            "привет мир sample",
            "你好世界 sample",
            "こんにちは世界 sample",
            "안녕하세요 sample",
            "नमस्ते sample",
        ] {
            assert_eq!(redact(benign), benign, "benign changed: {benign:?}");
            assert_eq!(
                redact_capped(benign, 500),
                benign,
                "benign capped changed: {benign:?}"
            );
            assert!(!contains_secret(benign), "benign flagged: {benign:?}");
        }
        // A reserved-glyph benign label is clean;
        // blank filler is hostile format, so the
        // label gate rejects it even when the
        // wrapped prose itself stands.
        assert!(is_clean_label("\u{558}hello world\u{558} sample"));
        assert!(!is_clean_label("\u{115f}hello world\u{115f} sample"));
        // Benign conflicts, flagged explicitly in
        // the PR not saved by finite exceptions:
        // ordinary wrapped words with a stopword
        // tail arm fail-closed in reserved and
        // blank spellings too.
        for conflict in [
            "\u{558}hello world\u{558} required",
            "\u{115f}hello world\u{115f} required",
            "\u{13460}hello world\u{13460} required",
        ] {
            assert_ne!(redact(conflict), conflict, "conflict stood: {conflict:?}");
            assert!(contains_secret(conflict), "conflict missed: {conflict:?}");
            assert!(!is_clean_label(conflict), "conflict label: {conflict:?}");
        }
        // Repeated/nested/unclosed reserved and
        // blank wrapper spellings stay bounded.
        let start = std::time::Instant::now();
        for flood in [
            "\u{558}code hunterletters\u{558} required ".repeat(5_000),
            "\u{115f}code hunterletters\u{115f} required ".repeat(5_000),
            "\u{558}code hunterletters required ".repeat(5_000),
            "&#x558;code hunterletters&#x558; required ".repeat(5_000),
            format!(
                "{}hunterletters{}",
                "\u{558}".repeat(4_000),
                "\u{558}".repeat(4_000)
            ),
            format!(
                "{}hunterletters{}",
                "\u{115f}".repeat(4_000),
                "\u{115f}".repeat(4_000)
            ),
        ] {
            let _ = redact(&flood);
            let _ = contains_secret(&flood);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "flood regression: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn bounded_hostile_input() {
        // Quadratic guard shapes from the firewall round.
        let text = "a=".repeat(10_000);
        let _ = redact(&text);
        let text = format!("password={}", "x".repeat(100_000));
        let out = redact(&text);
        assert!(!out.contains("xxxx"), "huge value leaked");
        let text = "/segment".repeat(5_000);
        let _ = redact(&text);
        let text = "é".repeat(5_000) + "password=hunter2secret";
        assert!(!redact(&text).contains(SECRET));
        // Expensive shapes: slash floods, entity repeats,
        // spaced single letters (linear, large constant).
        let _ = redact(&"a/".repeat(20_000));
        let _ = redact(&"&amp;".repeat(10_000));
        let _ = redact(&"a ".repeat(20_000));
        let _ = redact(&format!("password={}", "a1".repeat(30_000)));
        // Round 2 quadratic shapes: separator-boundary
        // rescans (`a./a-/a:`), slash floods in path
        // judging, and hostile-format floods past the
        // scan bound. Generous wall-clock pin: quadratic
        // at this size is orders of magnitude slower.
        let start = std::time::Instant::now();
        for shape in ["a.", "a-", "a:", "a/", "////"] {
            let _ = redact(&shape.repeat(16_000));
        }
        // Round 3: planted-marker flood. Re-running the
        // tail walk from every marker was quadratic
        // (~5.9k markers at the scan bound); the bounded
        // tail fails closed and consumes the run once.
        let _ = redact(&"[redacted]".repeat(6_000));
        let _ = redact(&"[redacted] ".repeat(6_000));
        assert!(contains_secret(&"[redacted] ".repeat(6_000)));
        let _ = redact(&format!("token={}", "[redacted] ".repeat(3_000)));
        // `@`-run flood: walking back over the run at every
        // `@` was quadratic; only the final `@` judges.
        let at_flood = format!("{}{}", "a".repeat(20_000), "@".repeat(20_000));
        let _ = redact(&at_flood);
        let _ = contains_secret(&at_flood);
        let _ = redact(&format!("{}@example.com", "@".repeat(20_000)));
        let _ = redact(&format!(
            "{}{}example.com",
            "a".repeat(20_000),
            "@".repeat(20_000)
        ));
        let flood = format!("{}password=hunter2secret", "\u{200b}".repeat(200_000));
        let out = redact(&flood);
        assert!(!out.contains(SECRET), "hostile flood leaked");
        assert!(contains_secret(&flood));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "quadratic shape regression: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn chief1241_extra_keys_bounded_count_length_and_duplicates() {
        // Count cap: keys past MAX_EXTRA_KEYS are ignored,
        // earlier keys still match.
        let many: Vec<String> = (0..MAX_EXTRA_KEYS + 50)
            .map(|i| format!("zebra{i}item"))
            .collect();
        let refs: Vec<&str> = many.iter().map(|s| s.as_str()).collect();
        let r = Redactor::with_extra_keys(&refs);
        assert_eq!(r.extra_keys.len(), MAX_EXTRA_KEYS);
        assert!(r.contains_secret("zebra0item=hunter2secret"));
        // The ignored key behaves exactly as if it had
        // never been supplied (the generic shape rules may
        // still fire; the extra-key rule must not add).
        let ignored = format!("zebra{}item hunter2secret", MAX_EXTRA_KEYS + 49);
        assert_eq!(
            r.contains_secret(&ignored),
            Redactor::new().contains_secret(&ignored)
        );
        assert!(r.contains_secret("zebra0item hunter2secret"));
        // Length cap at the boundary: 128 normalised chars
        // kept, 129 ignored (and a huge key is not walked
        // or retained whole).
        let at = "k".repeat(MAX_EXTRA_KEY_CHARS);
        let over = "k".repeat(MAX_EXTRA_KEY_CHARS + 1);
        let huge = "k".repeat(1_000_000);
        let r = Redactor::with_extra_keys(&[&at, &over, &huge, &at, "vault_ref", "vault-ref"]);
        assert_eq!(r.extra_keys.len(), 2, "{:?}", r.extra_keys.len());
        // Multibyte keys are judged by characters, not
        // bytes: 128-char Cyrillic kept, 129 ignored,
        // 3-char ignored despite 6 bytes.
        let mb_at = "\u{0436}".repeat(MAX_EXTRA_KEY_CHARS);
        let mb_over = "\u{0436}".repeat(MAX_EXTRA_KEY_CHARS + 1);
        let mb_short = "\u{0436}".repeat(3);
        let mb_65 = "\u{0436}".repeat(65);
        let r = Redactor::with_extra_keys(&[&mb_at, &mb_over, &mb_short, &mb_65]);
        assert_eq!(r.extra_keys.len(), 2, "{:?}", r.extra_keys.len());
        // Separator flood: raw scan is bounded, key with
        // too few alphanumerics in the examined window is
        // ignored; rejected-key flood stops at the
        // examined cap (a valid key past it is not seen).
        let sep = "-".repeat(1_000_000);
        let r = Redactor::with_extra_keys(&[&sep, "vault_ref"]);
        assert_eq!(r.extra_keys.len(), 1);
        let mut flood: Vec<&str> = vec!["x"; MAX_EXTRA_KEYS_EXAMINED];
        flood.push("vault_ref");
        let r = Redactor::with_extra_keys(&flood);
        assert_eq!(r.extra_keys.len(), 0);
        // Raw-bound truncation must fail closed: a key
        // whose first MAX_EXTRA_KEY_RAW_CHARS raw chars
        // normalise in-bounds but which continues past
        // the window is ignored whole, not admitted as
        // its prefix. Trailing separators alone past the
        // bound are likewise ignored (explicit policy).
        let prefix_tail = format!("vaultref{}banana", "-".repeat(1016));
        let trailing_sep = format!("vaultref{}", "-".repeat(2000));
        let r = Redactor::with_extra_keys(&[&prefix_tail, &trailing_sep]);
        assert_eq!(r.extra_keys.len(), 0, "{:?}", r.extra_keys);
        // Neither the true normalised key nor the prefix
        // gains extra-key redaction from the ignored key.
        for text in ["vaultrefbanana: hunter2secret", "vaultref: hunter2secret"] {
            assert_eq!(
                r.contains_secret(text),
                Redactor::new().contains_secret(text),
                "{text}"
            );
        }
        // Exactly at the raw bound is still admitted.
        let at_raw = format!("vaultref{}", "-".repeat(MAX_EXTRA_KEY_RAW_CHARS - 8));
        let r = Redactor::with_extra_keys(&[&at_raw]);
        assert_eq!(r.extra_keys.len(), 1);
        // Admission is not protection: every admitted key
        // must match end to end. Pin redaction (not just
        // admission length) at and past the old 64-byte
        // matcher cap — 65-char Cyrillic (130 bytes), a
        // 65-char ASCII key, and full-bound 128-char keys
        // in both scripts — in spaced, `:` and `=` forms.
        for key in [
            "\u{0436}".repeat(65),
            "k".repeat(65),
            "k".repeat(MAX_EXTRA_KEY_CHARS),
            "\u{0436}".repeat(MAX_EXTRA_KEY_CHARS),
        ] {
            let r = Redactor::with_extra_keys(&[&key]);
            assert_eq!(r.extra_keys.len(), 1);
            for sep in [" ", ": ", "="] {
                let text = format!("{key}{sep}hunter2secret");
                assert!(
                    r.contains_secret(&text),
                    "key len {} sep {sep:?}",
                    key.len()
                );
                let out = r.redact(&text);
                assert!(
                    !out.contains("hunter2secret"),
                    "key len {} sep {sep:?} leaked: {out}",
                    key.len()
                );
            }
        }
        // Phrase shape is not protection either: an
        // admitted key split into more than 16 words, or
        // spelled with a separator run over 64, must match
        // its own spelling in text end to end.
        let many_words = vec!["a"; 17].join("-");
        let r = Redactor::with_extra_keys(&[&many_words]);
        assert_eq!(r.extra_keys.len(), 1);
        for sep in [": ", " ", "="] {
            let text = format!("{many_words}{sep}hunter2secret");
            assert!(r.contains_secret(&text), "17-word sep {sep:?}");
            assert!(
                !r.redact(&text).contains("hunter2secret"),
                "17-word sep {sep:?} leaked"
            );
        }
        let r = Redactor::with_extra_keys(&["vault ref"]);
        assert_eq!(r.extra_keys.len(), 1);
        for run in [65usize, 100, 1025, 2000] {
            for filler in ["-", " "] {
                for sep in [": ", " "] {
                    let text = format!("vault{}ref{sep}hunter2secret", filler.repeat(run));
                    assert!(
                        r.contains_secret(&text),
                        "run {run} filler {filler:?} sep {sep:?}"
                    );
                    assert!(
                        !r.redact(&text).contains("hunter2secret"),
                        "run {run} filler {filler:?} sep {sep:?} leaked"
                    );
                }
            }
        }

        // Separator class: admission strips every
        // non-alphanumeric, so every separator spelling
        // of an admitted key must match end to end, and
        // built-in keys join the same way.
        for key in ["vault/ref", "vault~ref", "vault ref"] {
            let r = Redactor::with_extra_keys(&[key]);
            assert_eq!(r.extra_keys.len(), 1);
            for joiner in [
                "/", "\\", "+", "~", ";", ",", "|", "#", "@", "\u{2013}", "-", "_", ".", " ",
            ] {
                for sep in [": ", " "] {
                    let text = format!("vault{joiner}ref{sep}hunter2secret");
                    assert!(
                        r.contains_secret(&text),
                        "key {key:?} joiner {joiner:?} sep {sep:?}"
                    );
                    assert!(
                        !r.redact(&text).contains("hunter2secret"),
                        "key {key:?} joiner {joiner:?} sep {sep:?} leaked"
                    );
                    assert!(
                        !r.redact_capped(&text, 200).contains("hunter2secret"),
                        "key {key:?} joiner {joiner:?} sep {sep:?} capped leaked"
                    );
                }
            }
        }
        assert!(contains_secret("pass/word: hunter2secret"));
        assert!(!redact("pass/word: hunter2secret").contains("hunter2secret"));
        // Terminator separators join the same way:
        // admission strips `:`/`=`/quotes/brackets like
        // every other non-alphanumeric, so a key admitted
        // in a terminator spelling, and an admitted key
        // spelled with terminators in text, must judge
        // end to end (contains + display + capped) in
        // explicit and spaced forms. Folded (fullwidth/
        // curly) and encoded spellings decode to the same
        // terminators and take the same path; built-in
        // keys join likewise.
        let assert_redacts = |r: &Redactor, text: &str| {
            assert!(r.contains_secret(text), "{text:?} not judged");
            assert!(
                !r.redact(text).contains("hunter2secret"),
                "{text:?} leaked: {}",
                r.redact(text)
            );
            assert!(
                !r.redact_capped(text, 500).contains("hunter2secret"),
                "{text:?} capped leaked: {}",
                r.redact_capped(text, 500)
            );
        };
        for joiner in [":", "=", "\"", "'", "`", "<", ">"] {
            let key = format!("vault{joiner}ref");
            let r = Redactor::with_extra_keys(&[&key]);
            assert_eq!(r.extra_keys.len(), 1, "key {key:?}");
            for sep in [": ", " "] {
                assert_redacts(&r, &format!("{key}{sep}hunter2secret"));
            }
            let r = Redactor::with_extra_keys(&["vault ref"]);
            for sep in [": ", " "] {
                assert_redacts(&r, &format!("vault{joiner}ref{sep}hunter2secret"));
            }
            assert_redacts(
                &Redactor::new(),
                &format!("pass{joiner}word: hunter2secret"),
            );
        }
        for joiner in [
            "\u{ff1a}", "\u{ff1d}", "\u{ff02}", "\u{ff1c}", "\u{ff1e}", "\u{201c}", "\u{201d}",
            "\u{2018}", "\u{2019}",
        ] {
            let key = format!("vault{joiner}ref");
            let r = Redactor::with_extra_keys(&[&key]);
            assert_eq!(r.extra_keys.len(), 1, "key {key:?}");
            assert_redacts(&r, &format!("{key}: hunter2secret"));
            let r = Redactor::with_extra_keys(&["vault ref"]);
            assert_redacts(&r, &format!("vault{joiner}ref: hunter2secret"));
            assert_redacts(
                &Redactor::new(),
                &format!("pass{joiner}word: hunter2secret"),
            );
        }
        for joiner in [
            "%3A", "%3D", "%22", "%27", "%60", "%3C", "%3E", "&#58;", "&#61;", "&#34;", "\\u003a",
            "\\u003d", "\\u0022",
        ] {
            let r = Redactor::with_extra_keys(&["vault ref"]);
            assert_redacts(&r, &format!("vault{joiner}ref: hunter2secret"));
            assert_redacts(
                &Redactor::new(),
                &format!("pass{joiner}word: hunter2secret"),
            );
        }
        // Compound phrases classify past the admitted/
        // exact key length, up to the classification
        // bound: an extra key split across words plus an
        // `id`/`value`/`code` suffix, an extra key with a
        // glued qualifier, and a built-in qualifier plus
        // `key` in implicit form.
        let extra30 = "k".repeat(30);
        let r = Redactor::with_extra_keys(&[&extra30]);
        assert_eq!(r.extra_keys.len(), 1);
        for suffix in ["id", "value", "code"] {
            for sep in [": ", " "] {
                assert_redacts(
                    &r,
                    &format!(
                        "{} {}{suffix}{sep}hunter2secret",
                        "k".repeat(15),
                        "k".repeat(15)
                    ),
                );
            }
        }
        let r = Redactor::with_extra_keys(&["vault ref"]);
        for sep in [": ", " "] {
            assert_redacts(
                &r,
                &format!("{}vault ref{sep}hunter2secret", "a".repeat(30)),
            );
        }
        assert_redacts(
            &Redactor::new(),
            &format!("{} key hunter2secret", "a".repeat(27)),
        );
        assert_redacts(
            &Redactor::new(),
            &format!("{} key: hunter2secret", "a".repeat(27)),
        );
        // Whole-consumption neighbours: crossing a
        // terminator must not shrink a header/passphrase
        // value to the fused phrase's tail, and a fused
        // key past a shorter key still judges.
        let r = Redactor::with_extra_keys(&["vault ref"]);
        for text in [
            "Cookie: session=abc123; other=hunter2secret",
            "Set-Cookie: session=abc123; other=hunter2secret",
            "Cookie: theme=dark; session=hunter2secret",
            "secret:key: hunter2secret",
            "password:key: hunter2secret",
        ] {
            assert_redacts(&r, text);
        }
        assert!(
            !r.redact("Cookie: session=abc123; other=hunter2secret")
                .contains("abc123"),
            "cookie header not consumed whole"
        );
        assert!(
            !r.redact("password: api key hunter2secret horse")
                .contains("horse"),
            "passphrase tail leaked"
        );
        // Benign neighbours stand in every sink.
        for text in [
            "session: GNOME",
            "password field is required",
            "key findings",
            "auth failed",
            "/run/media/user/USB",
            "meeting at 12:30",
            "ratio: 3:2",
            "tokens: 5 remaining",
        ] {
            assert!(!r.contains_secret(text), "{text:?} judged secret");
            assert_eq!(r.redact(text), text, "{text:?} over-redacted");
            assert_eq!(r.redact_capped(text, 500), text, "{text:?} capped changed");
        }
        // Flood bound with a short extra key present:
        // caps derive from the admitted key, so spaced /
        // dashed single-letter floods stay near the
        // no-extra-key cost. Generous wall-clock pin.
        let r = Redactor::with_extra_keys(&["vault ref"]);
        let start = std::time::Instant::now();
        for shape in ["a ", "a-"] {
            let _ = r.redact(&shape.repeat(20_000));
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "extra-key flood regression: {:?}",
            start.elapsed()
        );
    }
}
