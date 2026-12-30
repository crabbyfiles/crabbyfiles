//! Bundle completeness: preferences persistence, CSV export, health
//! summary and UI labels in four locales. Pure logic, no deps.

use crate::{Counts, Service, ServiceState, Startup, StateFilter, ThemeChoice};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale {
    #[default]
    En,
    Fr,
    De,
    Es,
}

pub fn parse_locale(s: &str) -> Option<Locale> {
    // Length-capped first: a real locale spelling is a few
    // dozen bytes; without this the language segment is
    // lower-cased into a fresh allocation of input size.
    if s.len() > 64 {
        return None;
    }
    // Shape-checked: `en-`, `en--US` and `-en` are not locales a
    // system reports; accepting them let a truncated/garbled
    // persisted value silently select a language. A suffix such
    // as `_US.UTF-8` or `@euro` is a real locale spelling.
    let (lang, rest) = match s.find(['-', '_']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    if let Some(rest) = rest {
        // Segment shape: non-empty alphanumeric segments joined by
        // single separators, at most one codeset '.' before at
        // most one modifier '@'. `en_US..UTF-8`, `fr-FR@` and
        // `en_US@euro.UTF-8` are not locales a system reports.
        let mut dots = 0;
        let mut ats = 0;
        let mut prev_sep = true; // rest must start alphanumeric
        let mut ok = !rest.is_empty();
        for c in rest.chars() {
            if c.is_ascii_alphanumeric() {
                prev_sep = false;
            } else if matches!(c, '-' | '_' | '.' | '@') {
                if prev_sep {
                    ok = false;
                    break;
                }
                prev_sep = true;
                match c {
                    '.' => {
                        dots += 1;
                        if dots > 1 || ats > 0 {
                            ok = false;
                            break;
                        }
                    }
                    '@' => {
                        ats += 1;
                        if ats > 1 {
                            ok = false;
                            break;
                        }
                    }
                    _ => {}
                }
            } else {
                ok = false;
                break;
            }
        }
        if !ok || prev_sep {
            return None;
        }
    }
    match lang.to_ascii_lowercase().as_str() {
        "en" => Some(Locale::En),
        "fr" => Some(Locale::Fr),
        "de" => Some(Locale::De),
        "es" => Some(Locale::Es),
        _ => None,
    }
}

impl Locale {
    pub fn code(self) -> &'static str {
        foundation::i18n::locale_code(match self {
            Locale::En => 0,
            Locale::Fr => 1,
            Locale::De => 2,
            Locale::Es => 3,
        })
    }
}

pub struct Labels {
    pub running: &'static str,
    pub stopped: &'static str,
    pub failed: &'static str,
    pub enabled_boot: &'static str,
    pub search: &'static str,
    pub service: &'static str,
    pub status: &'static str,
    pub startup: &'static str,
    pub dependencies: &'static str,
    pub no_matches: &'static str,
    pub no_selection: &'static str,
    pub refresh: &'static str,
}

pub fn labels(locale: Locale) -> Labels {
    match locale {
        Locale::En => Labels {
            running: "RUNNING",
            stopped: "STOPPED",
            failed: "FAILED",
            enabled_boot: "ENABLED AT BOOT",
            search: "Search name or description…",
            service: "Service",
            status: "Status",
            startup: "Startup",
            dependencies: "Dependencies",
            no_matches: "No services match",
            no_selection: "No service selected",
            refresh: "Refresh",
        },
        Locale::Fr => Labels {
            running: "EN COURS",
            stopped: "ARRÊTÉS",
            failed: "EN ÉCHEC",
            enabled_boot: "ACTIVÉS AU DÉMARRAGE",
            search: "Rechercher un nom ou une description…",
            service: "Service",
            status: "État",
            startup: "Démarrage",
            dependencies: "Dépendances",
            no_matches: "Aucun service ne correspond",
            no_selection: "Aucun service sélectionné",
            refresh: "Actualiser",
        },
        Locale::De => Labels {
            running: "LAUFEND",
            stopped: "GESTOPPT",
            failed: "FEHLGESCHLAGEN",
            enabled_boot: "BEIM BOOT AKTIVIERT",
            search: "Name oder Beschreibung suchen…",
            service: "Dienst",
            status: "Status",
            startup: "Starttyp",
            dependencies: "Abhängigkeiten",
            no_matches: "Keine Dienste gefunden",
            no_selection: "Kein Dienst ausgewählt",
            refresh: "Aktualisieren",
        },
        Locale::Es => Labels {
            running: "EN EJECUCIÓN",
            stopped: "DETENIDOS",
            failed: "CON ERRORES",
            enabled_boot: "ACTIVADOS AL ARRANCAR",
            search: "Buscar nombre o descripción…",
            service: "Servicio",
            status: "Estado",
            startup: "Inicio",
            dependencies: "Dependencias",
            no_matches: "Ningún servicio coincide",
            no_selection: "Ningún servicio seleccionado",
            refresh: "Actualizar",
        },
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Prefs {
    pub theme: Option<ThemeChoice>,
    pub filter: StateFilter,
    pub query: String,
    pub selected: Option<String>,
    pub locale: Locale,
}

/// Manual `Debug`: the search query and selected id are
/// user/hostile text and may carry a credential shape
/// (`password=…` typed into search). A derived impl would
/// print them verbatim into any log that formats prefs, so
/// both go through the same redact-before-cap path as export.
impl std::fmt::Debug for Prefs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prefs")
            .field("theme", &self.theme)
            .field("filter", &self.filter)
            .field("query", &redact_display_capped(&self.query, 200, false))
            .field(
                "selected",
                &self
                    .selected
                    .as_deref()
                    .map(|s| redact_display_capped(s, 256, false)),
            )
            .field("locale", &self.locale)
            .finish()
    }
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            theme: None,
            filter: StateFilter::All,
            query: String::new(),
            selected: None,
            locale: Locale::En,
        }
    }
}

pub fn filter_name(f: StateFilter) -> &'static str {
    match f {
        StateFilter::All => "all",
        StateFilter::Running => "running",
        StateFilter::Stopped => "stopped",
        StateFilter::Failed => "failed",
        StateFilter::Enabled => "enabled",
        StateFilter::Disabled => "disabled",
    }
}

pub fn parse_filter(s: &str) -> Option<StateFilter> {
    StateFilter::ALL.into_iter().find(|f| filter_name(*f) == s)
}

/// Extended invisible/format set (proof57/64 parity): soft hyphen,
/// ALM, Khmer inherent, MVS, ZW/bidi, invisible operators and
/// deprecated formats, braille/Hangul blanks, interlinear
/// annotation and tag characters. None render as themselves, so
/// keeping them only lets hostile text spoof a clean identity.
pub(crate) fn is_format_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
                            | '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}'
                            | '\u{0890}'..='\u{0891}' | '\u{08e2}'
                            | '\u{110bd}' | '\u{110cd}'
                            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{206f}'
                            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                            | '\u{ffa0}' | '\u{feff}' | '\u{fff9}'..='\u{fffc}'
                            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                            | '\u{e0000}'..='\u{e007f}'
                            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

pub(crate) fn sanitize_text(s: &str, cap: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_format_char(*c))
        .take(cap)
        .collect()
}

/// Extra chars scanned past a display cap before redacting.
/// Capping first leaked the prefix of any secret whose
/// recognisable shape completed past the cap (a JWT cut before
/// its second dot, `https://user:pass` cut before the `@`, a
/// Digest `response=` past the cut): the redactor never saw
/// the shape, so the partial secret stood. Redacting a bounded
/// window that extends past the cap, then capping the redacted
/// result, closes that without scanning unbounded input.
pub(crate) const REDACT_SCAN_EXTRA: usize = 8192;

pub(crate) const REDACTED_MARKER: &str = "[redacted]";

/// Strip-join cleaning for redaction judgement: format and
/// non-whitespace control chars are removed outright, joining
/// the halves they split (`pass<ESC>word=`, `tok<ZWSP>en=`),
/// while whitespace controls become a plain space so they stay
/// separators (`--password<TAB>value` is still key + value,
/// not one joined token). Collects at most `cap` cleaned
/// chars, however much format/control padding precedes them:
/// padding must not push a credential that lands inside the
/// retained region out of the scan window ("sanitize-wide").
fn sanitize_wide(text: &str, cap: usize) -> String {
    text.chars()
        .filter_map(|c| {
            if matches!(c, '\t' | '\n' | '\r') {
                Some(' ')
            } else if c.is_control() || is_format_char(c) {
                None
            } else {
                Some(c)
            }
        })
        .take(cap)
        .collect()
}

/// Supplemental redaction stage of the bundle pipeline:
/// the services-local auth shapes below, applied to the
/// scan window before the guarded shared redactor, with
/// the shared supplement home in `crabby-redact` routed
/// after the guarded stage (see `guarded_shared_stage`)
/// and the local stage again after it so a shape the
/// shared pass exposes (a Digest param behind a joined
/// tail) still judges.
///
/// The shared pass routes at token level, gated on a
/// supplement-key segment or badge/entity material in
/// the token: that is the judgement services lacked
/// (joined/badge/entity key spellings and the union
/// supplement key set — `bindpw-…`, `password★…`,
/// `authenticate=…` leaked through the local stage and
/// the foundation alone). The shared phrase/generic
/// judgement is not routed wholesale: it eats benign
/// services neighbours the pipeline pins standing
/// (`--verbose` after a program path, `monkey=banana`,
/// query assignments behind a credential value), so
/// phrase and generic-assignment judgement stays with
/// the services pipeline and the foundation, and benign
/// query assignments behind a shared-judged credential
/// value are restored below. Ordinary prose and config
/// neighbours stand exact (`menu today`, `theme=dark`,
/// `colleague#menu`); an ordinary badge-joined word
/// (`colleague★plainsecret`, `colleague#plainsecret`,
/// a fragment tail like `frag#section`) arms
/// fail-closed under the shared judgement, flagged
/// benign conflicts, not excepted.
pub(crate) fn redact_auth_supplement(text: &str) -> String {
    redact_auth_supplement_local(text)
}

/// Guarded foundation stage plus the shared supplement
/// home, in that order: the guarded stage's tail-hold
/// preserves a benign tail behind a credential value
/// (`token=… friendly`) only while the value is still
/// live, so shared pre-redaction to a marker would let
/// the foundation consume the tail as list continuation.
/// Shared token judgement therefore runs on the guarded
/// output (marker tokens stand, joined/badge/union
/// shapes the foundation left now arm), then the local
/// auth stage again for any shape the shared pass
/// exposes.
fn guarded_shared_stage(supplemented: &str, cap: usize) -> String {
    let guarded = crate::unitfiles::redact_exec_capped_guarded(supplemented, cap);
    let shared = shared_supplement_tokens(&guarded);
    if shared == guarded {
        guarded
    } else {
        redact_auth_supplement_local(&shared)
    }
}

/// Shared supplement token judgement over `text`,
/// preserving whitespace exactly. Each token judges
/// once, so floods stay linear; a gated token past the
/// shared scan bound collapses to the marker rather
/// than standing unscanned. A marker inside a token
/// does not shield the rest of it: the non-marker
/// material either side judges on its own, so a
/// planted or genuine marker behind a joined/badge
/// credential shape (`bindpw-…&y=[redacted]`) cannot
/// launder it, while benign marker neighbours
/// (`theme=dark&y=[redacted]`) stand exact.
fn shared_supplement_tokens(text: &str) -> String {
    // Credential-key assignments judge across token
    // spacing first, while the key word still stands:
    // token judgement alone would arm the key segment
    // and leave a spaced value behind it.
    let assigned = key_assignment_judgement(text);
    let text = assigned.as_str();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let ws_len = rest
            .char_indices()
            .find(|(_, c)| !c.is_whitespace())
            .map_or(rest.len(), |(idx, _)| idx);
        if ws_len > 0 {
            out.push_str(&rest[..ws_len]);
            rest = &rest[ws_len..];
            continue;
        }
        let tok_len = rest
            .char_indices()
            .find(|(_, c)| c.is_whitespace())
            .map_or(rest.len(), |(idx, _)| idx);
        out.push_str(&shared_supplement_token(&rest[..tok_len]));
        rest = &rest[tok_len..];
    }
    spaced_joiner_judgement(&out)
}

/// Spaced or encoded joiner judgement: a segment
/// chain spelled with whitespace around its joiners
/// (`colleague \ menu \ hunter2`, tab/NBSP spacing,
/// a repeated joiner), with percent/entity/fullwidth
/// joiner spellings (`colleague %5c hunter2`,
/// `colleague&#92;hunter2`), or with a spaced badge
/// joiner (`colleague # today`) is the same chain as
/// the glued spelling, so judge it across the spacing
/// in one linear scan. The final segment judges by
/// the shared tail probe whatever joiner category
/// spelled the chain; a credential-key segment arms
/// the segment behind it; a badge joiner is never
/// exempt, so a badge-joined segment arms exactly
/// where the shared badge judgement arms it, while
/// benign badge neighbours (`colleague # menu`,
/// `theme # dark`) stand exact. Intermediate path
/// segments are not tail material (`path \ to \
/// file` stands exact), and a combining mark on a
/// benign segment stands exact (`colleague \
/// cafe\u{301}`), folded before judging. An ordinary
/// final segment the shared judgement arms
/// (`colleague \ menu \ today`) stands exact:
/// backslash and slash are path joiners, badge
/// joiners are never exempt.
fn spaced_joiner_judgement(text: &str) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Joiner {
        Path,
        Badge,
        // Plus/percent joiners: the segment behind
        // them judges by tail category exactly as
        // behind a path joiner (`colleague + hunter2`
        // arms, `colleague + menu`, `x +cmd`, and
        // ordinary percent prose stand exact), with
        // no literal-glyph exemption from the chain
        // judgement itself.
        SoftBadge,
    }
    fn is_combining(c: char) -> bool {
        matches!(c,
            '\u{300}'..='\u{36f}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{fe20}'..='\u{fe2f}')
    }
    fn word_run(text: &str, start: usize) -> usize {
        let mut end = start;
        let mut chars = text[start..].char_indices().peekable();
        while let Some((idx, c)) = chars.next() {
            if c.is_alphanumeric() || is_combining(c) {
                end = start + idx + c.len_utf8();
            } else if matches!(c, '-' | '_' | '.')
                && chars
                    .peek()
                    .is_some_and(|&(_, next)| next.is_alphanumeric())
            {
                end = start + idx + c.len_utf8();
            } else {
                break;
            }
        }
        end
    }
    fn skip_spaces(text: &str, mut i: usize) -> usize {
        while i < text.len() && text[i..].starts_with(|c: char| c.is_whitespace()) {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
        i
    }
    fn bare_key(word: &str) -> bool {
        crabby_redact::supplement::supplement_bare_key_word(
            &crabby_redact::supplement::folded_text(word),
        )
    }
    // Joiner spelling at `at`, judged by folded
    // category, not by a finite spelling list: a
    // literal path/badge glyph, a percent spelling
    // at any encoding depth (`%5c`, `%255c`,
    // `%25255c`, `%23`), a numeric entity with any
    // zero padding (`&#92;`, `&#00092;`, `&#x5c;`),
    // a named entity the folded view decodes
    // (`&bsol;`, `&num;`), or a fullwidth glyph is
    // the same joiner as its literal twin. Badge
    // glyphs include `!` and `~`: no badge
    // category is exempt. The
    // spelling window is bounded on a char
    // boundary, so a multibyte segment at the
    // window edge never rescans the suffix.
    // Returns its end, category, and whether the
    // spelling itself (encoded) needs judging even
    // glued, where a literal glued chain was
    // already judged at token level.
    fn glyph_category(c: char) -> Option<Joiner> {
        if matches!(c, '\\' | '/') {
            return Some(Joiner::Path);
        }
        if matches!(c, '+' | '%') {
            return Some(Joiner::SoftBadge);
        }
        if !c.is_alphanumeric()
            && !c.is_whitespace()
            && !matches!(
                c,
                '=' | ':'
                    | '@'
                    | '?'
                    | '&'
                    | ';'
                    | ','
                    | '|'
                    | '-'
                    | '_'
                    | '.'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
            )
        {
            return Some(Joiner::Badge);
        }
        None
    }
    // Spelling window for encoded joiner material:
    // every scan in `joiner_at` is bounded by it, so a
    // glued entity/percent flood never rescans the
    // suffix per word head. A spelling past the window
    // fails closed as a truncated badge joiner (the
    // residue segment and the spaced tail behind it
    // still judge), never stands the tail.
    const SPELLING_WINDOW: usize = 128;
    // Residue glued to a truncated spelling, with a
    // spaced tail behind it: the spelling plus its
    // residue is one judgement position, so consume
    // the residue segment and let the tail segment
    // judge exactly as behind the complete spelling
    // (`%5zz hunter2`, `&#92zz hunter2`,
    // `&bsolzz hunter2`). The residue segment judges
    // by category whatever glyphs spell it — word-run
    // glyphs, non-ASCII letters, identifier joiners,
    // and punctuation residue alike (`%5zz.zz`,
    // `%5zz-zz`, `%5zz_zz`, `%5éé` before the tail) —
    // never one ASCII-alphanumeric run. Only a benign
    // residue segment is consumed as the judgement
    // position; a credential-shaped residue segment
    // is left as the segment itself and arms by tail
    // category (`&bsolhunter2 menu`). A glued tail
    // with no spacing is likewise the segment itself.
    // The segment scan is bounded by the spelling
    // window: a residue segment past it is left to
    // segment judgement and the residue scan behind
    // the chain, failing closed, never rescanning a
    // glued flood per word head.
    fn residue_end(text: &str, start: usize) -> Option<usize> {
        let mut end = start;
        while end < text.len() {
            let c = text[end..].chars().next().unwrap_or('\0');
            if c.is_whitespace() {
                break;
            }
            end += c.len_utf8();
            if end - start > SPELLING_WINDOW {
                return None;
            }
        }
        if end == start {
            return None;
        }
        (spaced_tail_after(text, end) && tail_segment_stands(&text[start..end])).then_some(end)
    }
    fn spaced_tail_after(text: &str, end: usize) -> bool {
        // Spacing, then punctuation residue by
        // category — any punctuation or symbol
        // segment, repeated without a finite count
        // (`%5zz ; hunter2`, `%5zz - hunter2`,
        // `%5zz . hunter2`, `%5zz ( hunter2`) — then
        // the spaced tail is the same judgement
        // position. Punctuation material past the
        // spelling window fails closed as residue
        // with a tail behind it; the chain and the
        // residue scan then advance past it once.
        let mut tail = skip_spaces(text, end);
        if tail == end {
            return false;
        }
        loop {
            if tail >= text.len() {
                return false;
            }
            if text[tail..].starts_with(|c: char| c.is_alphanumeric()) {
                return true;
            }
            let punct_start = tail;
            while tail < text.len() {
                let c = text[tail..].chars().next().unwrap_or('\0');
                if c.is_alphanumeric() || c.is_whitespace() {
                    break;
                }
                tail += c.len_utf8();
                if tail - end > SPELLING_WINDOW {
                    return true;
                }
            }
            if tail == punct_start {
                return false;
            }
            let next = skip_spaces(text, tail);
            if next == tail {
                // A word glued behind punctuation
                // residue is the tail segment.
                return tail < text.len()
                    && text[tail..].starts_with(|c: char| c.is_alphanumeric());
            }
            tail = next;
        }
    }
    // A glued residue segment behind a cut spelling,
    // with spaced material behind the segment
    // (`&b.zz hunter2`, `&bs-zz hunter2`,
    // `&béé hunter2`): the cut spelling plus its
    // residue is one judgement position whatever
    // glyphs spell the residue. The segment scan is
    // bounded by the spelling window and fails
    // closed past it, so a glued ampersand flood
    // (`&b&b&b…`) is consumed by the chain and the
    // residue scan once, never rescanned per head.
    fn spaced_word_behind_segment(text: &str, start: usize) -> bool {
        let mut end = start;
        while end < text.len() {
            let c = text[end..].chars().next().unwrap_or('\0');
            if c.is_whitespace() {
                break;
            }
            end += c.len_utf8();
            if end - start > SPELLING_WINDOW {
                return true;
            }
        }
        end > start && spaced_tail_after(text, end)
    }
    // Returns the joiner end, category, and whether
    // the spelling was encoded, truncated (residue
    // category), or past the spelling window (long:
    // the spaced tail behind its residue judges).
    fn joiner_at(text: &str, at: usize) -> Option<(usize, Joiner, bool, bool, bool)> {
        let rest = &text[at..];
        let c = rest.chars().next()?;
        if c == '%' {
            // Encoded-joiner residue an earlier stage
            // left marked (`%25[redacted]` from a
            // triple-encoded joiner) is the same
            // joiner, not a shield for the tail.
            let lower_prefix: String = rest
                .chars()
                .take(13)
                .collect::<String>()
                .to_ascii_lowercase();
            for spelling in ["%25[redacted]", "%[redacted]"] {
                if lower_prefix.starts_with(spelling) {
                    return Some((at + spelling.len(), Joiner::Path, true, false, false));
                }
            }
            // Percent spelling at any encoding depth:
            // each layer spells the percent as `25`
            // before the final hex byte (`%5c`,
            // `%255c`, `%25255c`, and deeper). Parse
            // the spelling generatively: the final
            // byte decides the category, so an
            // encoded ordinary glyph (`%253A`, a
            // double-encoded colon in a URL) is not
            // a badge percent plus a tail, while a
            // literal percent sign is badge material
            // exactly as its encoded/fullwidth twins
            // are. The scan is bounded by the spelling
            // window; a spelling past it fails closed
            // as a truncated badge joiner whose residue
            // and spaced tail still judge, never
            // standing the tail. A truncated encoded
            // spelling likewise fails closed.
            let bytes = rest.as_bytes();
            let pair = |pos: usize| -> Option<&[u8]> {
                bytes
                    .get(pos..pos + 2)
                    .filter(|pair| pair.iter().all(|b| b.is_ascii_hexdigit()))
            };
            // Truncated percent spelling (`%5`,
            // `%zz`, `%5z`, `%5éé`, `%é` before the
            // tail) fails closed as joiner material
            // whatever residue follows, in any script:
            // consume the percent and up to the two
            // residue characters a complete spelling
            // would carry, so the segment behind it
            // judges by tail category exactly as
            // behind `%5c`. A literal percent before
            // spacing or punctuation residue
            // (`colleague % menu`,
            // `colleague %- hunter2`) keeps its soft
            // badge category below, and the chain
            // judges the punctuation residue and the
            // tail behind it by category.
            if pair(1).is_none()
                && rest[1..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphanumeric())
            {
                let mut end = 1usize;
                for c in rest[1..].chars().take(2) {
                    if !c.is_alphanumeric() {
                        break;
                    }
                    end += c.len_utf8();
                }
                // Residue glued past the truncated
                // spelling (`%5zz`, `%zzz`) is part of
                // the same judgement position.
                if let Some(residue) = residue_end(text, at + end) {
                    end = residue - at;
                }
                return Some((at + end, Joiner::Badge, true, true, false));
            }
            if pair(1).is_some() {
                let mut pos = 1usize;
                loop {
                    if pos + 2 > SPELLING_WINDOW {
                        return Some((at + SPELLING_WINDOW, Joiner::Badge, true, true, true));
                    }
                    let Some(current) = pair(pos) else {
                        // Truncated spelling: consume the
                        // percent run and fail closed,
                        // residue included.
                        let mut end = pos;
                        while end < rest.len()
                            && end < SPELLING_WINDOW
                            && rest.as_bytes()[end].is_ascii_hexdigit()
                        {
                            end += 1;
                        }
                        if let Some(residue) = residue_end(text, at + end) {
                            end = residue - at;
                        }
                        return Some((at + end, Joiner::Badge, true, true, false));
                    };
                    if current == b"25" && pair(pos + 2).is_some() {
                        pos += 2;
                        continue;
                    }
                    let byte = u8::from_str_radix(std::str::from_utf8(current).unwrap_or("25"), 16)
                        .unwrap_or(b'%');
                    return glyph_category(byte as char)
                        .map(|kind| (at + pos + 2, kind, true, false, false));
                }
            }
            return glyph_category(c).map(|kind| (at + c.len_utf8(), kind, false, false, false));
        }
        if c == '&' {
            // Entity spelling ending in `;` whose
            // folded view is one joiner glyph. Numeric
            // entities parse generatively with any
            // zero padding (`&#92;`, `&#00092;`,
            // `&#x0005c;`); a spelling past the bounded
            // spelling window fails closed as a
            // truncated badge joiner whose residue and
            // spaced tail still judge. An earlier stage
            // may have marked inside a long entity
            // spelling (`&#000[redacted]00092;`): that
            // residue is the same joiner, never a
            // shield for the spaced tail.
            // Bound every scan to the spelling window:
            // scan only spelling characters
            // (alphanumerics, `#`, and marker brackets)
            // up to the window and stop at spacing or
            // any other glyph, so a glued ampersand
            // flood (`b &b&b&b…`, `&bsol&bsol…`) never
            // rescans the whole material run per word
            // head. Material past the window is a long
            // truncated spelling, consumed by window.
            let mut material_end = 0usize;
            for (idx, ch) in rest.char_indices() {
                if !(ch == '&' || ch == '#' || ch == '[' || ch == ']' || ch.is_ascii_alphanumeric())
                {
                    break;
                }
                material_end = idx + ch.len_utf8();
                if material_end > SPELLING_WINDOW {
                    return Some((at + SPELLING_WINDOW, Joiner::Badge, true, true, true));
                }
            }
            if rest[material_end..].starts_with(';') {
                let prefix = &rest[..material_end];
                if prefix.contains(REDACTED_MARKER) || prefix.len() > 48 {
                    return Some((at + material_end + 1, Joiner::Badge, true, false, false));
                }
            }
            // Bounded by the material scan above: the
            // spelling run cannot pass the window.
            let spelling_end = rest[..material_end]
                .char_indices()
                .take_while(|&(_, ch)| ch == '&' || ch == '#' || ch.is_ascii_alphanumeric())
                .last()
                .map_or(0, |(idx, ch)| idx + ch.len_utf8());
            if rest[spelling_end..].starts_with(';') && spelling_end >= 2 {
                let spelling = &rest[..=spelling_end];
                if let Some(numeric) = spelling
                    .strip_prefix("&#")
                    .and_then(|body| body.strip_suffix(';'))
                {
                    let (digits, radix) = match numeric.strip_prefix(['x', 'X']) {
                        Some(hex) => (hex, 16),
                        None => (numeric, 10),
                    };
                    if !digits.is_empty() && digits.chars().all(|ch| ch.is_digit(radix)) {
                        let value = digits.chars().fold(0u32, |acc, ch| {
                            acc.saturating_mul(radix)
                                .saturating_add(ch.to_digit(radix).unwrap_or(0))
                        });
                        return match char::from_u32(value) {
                            Some(glyph) => glyph_category(glyph)
                                .map(|kind| (at + spelling_end + 1, kind, true, false, false)),
                            // Out-of-range entity material
                            // fails closed, never stands.
                            None => {
                                Some((at + spelling_end + 1, Joiner::Badge, true, false, false))
                            }
                        };
                    }
                    return Some((at + spelling_end + 1, Joiner::Badge, true, false, false));
                }
                if spelling.len() > 48 {
                    return Some((at + spelling_end + 1, Joiner::Badge, true, false, false));
                }
                let folded = crabby_redact::supplement::folded_text(spelling);
                let mut chars = folded.chars();
                if let (Some(glyph), None) = (chars.next(), chars.next()) {
                    if let Some(kind) = glyph_category(glyph) {
                        return Some((at + spelling_end + 1, kind, true, false, false));
                    }
                }
            }
            // Truncated entity spelling missing its
            // terminator (`&#92`, `&#x5c`, `&bsol`
            // before the tail) fails closed as
            // joiner material whatever residue
            // follows, exactly as its complete twin
            // judges: the spelling plus residue glued
            // to it (`&#92zz`, `&#x5czz`, `&bsolzz`,
            // `&numx`) is one judgement position and
            // the spaced tail behind the residue
            // judges, while a glued tail with no
            // spacing is the segment itself. A named
            // spelling is recognised generatively by
            // the folded view of its terminated twin,
            // never by a finite name list; a name cut
            // mid-spelling (`&b`, `&bs`, `&bso`) is the
            // same truncated category as a cut percent
            // spelling, one judgement across percent,
            // numeric-entity, and named-entity
            // truncation. Ordinary ampersand prose
            // (`colleague & menu`, `fish & chips`) is
            // not an entity spelling and stands exact.
            if let Some(numeric) = rest.strip_prefix("&#") {
                let (digits, radix, prefix_len) = match numeric.strip_prefix(['x', 'X']) {
                    Some(hex) => (
                        hex.chars()
                            .take_while(|ch| ch.is_digit(16))
                            .collect::<String>(),
                        16u32,
                        3usize,
                    ),
                    None => (
                        numeric
                            .chars()
                            .take_while(|ch| ch.is_ascii_digit())
                            .collect::<String>(),
                        10u32,
                        2usize,
                    ),
                };
                if !digits.is_empty() {
                    let value = digits.chars().fold(0u32, |acc, ch| {
                        acc.saturating_mul(radix)
                            .saturating_add(ch.to_digit(radix).unwrap_or(0))
                    });
                    let kind = char::from_u32(value)
                        .and_then(glyph_category)
                        .unwrap_or(Joiner::Badge);
                    let mut end = at + prefix_len + digits.len();
                    if let Some(residue) = residue_end(text, end) {
                        end = residue;
                    }
                    return Some((end, kind, true, true, false));
                }
                // No digits at all (`&#x`, `&#zz` before
                // the tail): residue glued to the cut
                // spelling is the same position.
                let mut end = at + 2;
                if let Some(residue) = residue_end(text, end) {
                    end = residue;
                }
                return Some((end, Joiner::Badge, true, true, false));
            }
            // Bounded by the material scan above.
            let name_end = at
                + 1
                + rest[1..]
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric())
                    .map(char::len_utf8)
                    .sum::<usize>();
            let name = &text[at + 1..name_end];
            for len in (2..=name.len().min(32)).rev() {
                let folded = crabby_redact::supplement::folded_text(&format!("&{};", &name[..len]));
                let mut chars = folded.chars();
                if let (Some(glyph), None) = (chars.next(), chars.next()) {
                    if let Some(kind) = glyph_category(glyph) {
                        // Residue glued past the recognised
                        // spelling (`&bsolzz`, `&numx`,
                        // `&bsolzz.zz`, `&bsol-zz`) with a
                        // spaced tail behind it is part of
                        // the same judgement position,
                        // whatever glyphs spell the residue
                        // segment. A credential-shaped
                        // residue segment is not consumed:
                        // it is left as the segment itself
                        // and arms by tail category
                        // (`&bsolhunter2 menu`).
                        let spelling_end = at + 1 + len;
                        let end = residue_end(text, spelling_end).unwrap_or(spelling_end);
                        return Some((end, kind, true, true, false));
                    }
                }
            }
            if name.is_empty() {
                return None;
            }
            if spaced_tail_after(text, name_end) || spaced_word_behind_segment(text, name_end) {
                // Name cut mid-spelling (`&b`, `&bs`,
                // `&bso` before the tail), or a cut name
                // with a residue segment glued behind it
                // whatever glyphs spell that segment
                // (`&b.zz hunter2`, `&bs-zz hunter2`,
                // `&béé hunter2`): truncated entity
                // material, one category across percent,
                // numeric-entity, and named-entity
                // truncation. The segment behind it and
                // every residue segment behind that judge
                // by tail category; the unknown glyph
                // does not badge-arm an ordinary tail
                // (`fish &chips today` stands exact).
                return Some((name_end, Joiner::Path, true, true, false));
            }
            if !tail_segment_stands(name) {
                // Glued credential-shaped name material
                // (`&bhunter2`) is the segment itself
                // behind a truncated spelling; a benign
                // glued name (`&chips`) is ordinary
                // ampersand prose and stands exact.
                return Some((at + 1, Joiner::Badge, true, true, false));
            }
            return None;
        }
        if !c.is_ascii() {
            // Fullwidth/compatibility glyph: its folded
            // view is the joiner category.
            let folded = crabby_redact::supplement::folded_text(&rest[..c.len_utf8()]);
            let mut chars = folded.chars();
            if let (Some(glyph), None) = (chars.next(), chars.next()) {
                if let Some(kind) = glyph_category(glyph) {
                    return Some((at + c.len_utf8(), kind, true, false, false));
                }
            }
            return None;
        }
        // Literal badge glyphs judge by the same
        // folded category as their encoded twins:
        // no literal glyph (`+`, `%`, `!`, `~`, `#`)
        // is exempt.
        glyph_category(c).map(|kind| (at + c.len_utf8(), kind, false, false, false))
    }
    // One joiner run between segments: repeated or
    // mixed joiner units, spacing between them
    // included (`\\ \\`, `/ /`, `\\ %5c`, `# #`),
    // is the same joiner as a single unit. A badge
    // unit anywhere makes the run a badge joiner,
    // never exempt. Returns the run end, category,
    // and whether any unit was encoded.
    fn joiner_run(text: &str, at: usize) -> Option<(usize, Joiner, bool, bool, bool)> {
        let mut end = at;
        let mut kind = Joiner::Path;
        let mut encoded = false;
        let mut truncated = false;
        let mut long = false;
        let mut units = 0usize;
        loop {
            let unit_start = skip_spaces(text, end);
            // Stop the run at segment material; a
            // following joiner after spacing belongs
            // to this run only before any segment.
            let Some((unit_end, unit_kind, unit_encoded, unit_truncated, unit_long)) =
                joiner_at(text, unit_start)
            else {
                break;
            };
            if unit_kind == Joiner::Badge {
                kind = Joiner::Badge;
            } else if unit_kind == Joiner::SoftBadge && kind == Joiner::Path {
                kind = Joiner::SoftBadge;
            }
            encoded |= unit_encoded;
            truncated |= unit_truncated;
            long |= unit_long;
            end = unit_end;
            units += 1;
            // No unit-count bound: a repeated joiner
            // run past any finite count is the same
            // joiner, consumed once in one linear
            // pass, never discarded to stand the tail.
        }
        if units == 0 {
            None
        } else {
            Some((end, kind, encoded, truncated, long))
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < text.len() {
        let c = text[i..].chars().next().unwrap_or('\0');
        if !c.is_alphanumeric() {
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        let head_end = word_run(text, i);
        // A marker an earlier stage left where an
        // encoded joiner stood (`colleague %25255c
        // hunter2` reaching here as `colleague
        // [redacted] hunter2`) does not shield the
        // spaced tail: judge it by tail category,
        // while ordinary prose tails stand exact
        // (`the [redacted] file`).
        {
            let mut cursor = head_end;
            let mut markers = 0usize;
            loop {
                let spaced = skip_spaces(text, cursor);
                if spaced > cursor && text[spaced..].starts_with(REDACTED_MARKER) {
                    markers += 1;
                    cursor = spaced + REDACTED_MARKER.len();
                } else {
                    break;
                }
            }
            if markers > 0 {
                let tail_start = skip_spaces(text, cursor);
                if tail_start > cursor
                    && tail_start < text.len()
                    && text[tail_start..].starts_with(|c: char| c.is_alphanumeric())
                {
                    let tail_end = word_run(text, tail_start);
                    if !tail_segment_stands(&text[tail_start..tail_end]) {
                        out.push_str(&text[i..tail_start]);
                        out.push_str(REDACTED_MARKER);
                        i = tail_end;
                        continue;
                    }
                }
            }
        }
        // Parse the whole chain once: segments and the
        // joiners between them, spacing included.
        let mut segments = vec![(i, head_end)];
        // Joiner start/end, category, judged across
        // spacing/encoding, truncated spelling, long
        // spelling, punctuation residue before the
        // segment behind it.
        let mut joiners: Vec<(usize, usize, Joiner, bool, bool, bool, bool)> = Vec::new();
        let mut cursor = head_end;
        loop {
            let joiner_start = skip_spaces(text, cursor);
            let spaced_before = joiner_start > cursor;
            let Some((joiner_end, kind, encoded, truncated, long)) = joiner_run(text, joiner_start)
            else {
                break;
            };
            let mut tail_start = skip_spaces(text, joiner_end);
            let spaced = spaced_before || tail_start > joiner_end;
            if tail_start >= text.len() {
                break;
            }
            let mut punct_residue = false;
            if !text[tail_start..].starts_with(|c: char| c.is_alphanumeric()) {
                // Punctuation residue between the joiner
                // and a spaced tail is part of the same
                // judgement position, judged by category
                // whatever glyph spells it — delimiter,
                // hyphen, dot, bracket, quote, or symbol
                // alike (`colleague %5zz ; hunter2`,
                // `colleague %5zz - hunter2`,
                // `colleague %5zz . hunter2`,
                // `colleague %5zz ( hunter2`,
                // `colleague \ - hunter2`,
                // `colleague %- hunter2`) — repeated
                // punctuation segments without a finite
                // count. The word behind the residue is
                // the segment and judges by tail
                // category, while a benign word stands
                // exact. Punctuation glued to both the
                // joiner and the word behind it is
                // structure or userinfo material, not a
                // spaced residue segment (`boom[31m`
                // ANSI residue, a URL `@me` segment):
                // the glued token judgement owns it and
                // benign structure stands exact. Spacing
                // on either side of the punctuation
                // material makes it a residue segment, as
                // does a truncated spelling before it:
                // residue glued to a cut spelling is one
                // judgement position however it is spelled
                // (`colleague &b.zz hunter2`).
                let mut punct_cursor = tail_start;
                let mut punct_spaced = tail_start > joiner_end;
                loop {
                    let punct_start = punct_cursor;
                    while punct_cursor < text.len() {
                        let c = text[punct_cursor..].chars().next().unwrap_or('\0');
                        if c.is_alphanumeric() || c.is_whitespace() {
                            break;
                        }
                        punct_cursor += c.len_utf8();
                    }
                    if punct_cursor == punct_start {
                        break;
                    }
                    punct_residue = true;
                    let word_start = skip_spaces(text, punct_cursor);
                    punct_spaced |= word_start > punct_cursor;
                    if word_start < text.len()
                        && text[word_start..].starts_with(|c: char| c.is_alphanumeric())
                    {
                        tail_start = word_start;
                        break;
                    }
                    if word_start == punct_cursor || word_start >= text.len() {
                        break;
                    }
                    punct_cursor = word_start;
                }
                if (!punct_spaced && !truncated)
                    || !text[tail_start..].starts_with(|c: char| c.is_alphanumeric())
                {
                    break;
                }
            }
            let tail_end = word_run(text, tail_start);
            joiners.push((
                joiner_start,
                joiner_end,
                kind,
                spaced || encoded || punct_residue,
                truncated,
                long,
                punct_residue,
            ));
            segments.push((tail_start, tail_end));
            cursor = tail_end;
        }
        if joiners.is_empty() {
            out.push_str(&text[i..head_end]);
            i = head_end;
            continue;
        }
        let chain_end = segments.last().map_or(head_end, |&(_, end)| end);
        // A literal glued chain was judged at token
        // level; only a spaced, encoded, or badge
        // joiner needs the cross-token judgement.
        if !joiners.iter().any(|&(_, _, _, judged, _, _, _)| judged) {
            out.push_str(&text[i..chain_end]);
            i = chain_end;
            continue;
        }
        let segment = |idx: usize| &text[segments[idx].0..segments[idx].1];
        // Delimiter suffix behind the chain judges
        // item by item, exactly as behind a glued
        // chain: a spaced chain never launders its
        // suffix (`colleague \\ menu \\ menu&y=…`),
        // and a benign assignment behind it stands.
        let suffix_end = text[chain_end..]
            .find(|c: char| c.is_whitespace())
            .map_or(text.len(), |pos| chain_end + pos);
        // Suffix material judges by assignment /
        // delimiter category whatever glyph starts
        // it: an assignment suffix behind the final
        // segment (`today=hunter2`, the colon twin)
        // judges exactly as behind a glued chain,
        // not only a delimiter-led suffix.
        let suffix = &text[chain_end..suffix_end];
        let judged_suffix = judge_marker_assignment_items(suffix);
        // A credential-key segment arms the segment
        // behind it and everything behind that, as in
        // the glued chain.
        let key_arm = (1..segments.len()).find(|&idx| {
            joiners[idx - 1].2 == Joiner::Path
                && (bare_key(segment(idx)) || bare_key(segment(idx - 1)))
        });
        if let Some(idx) = key_arm {
            out.push_str(&text[i..segments[idx].0]);
            out.push_str(REDACTED_MARKER);
            out.push_str(&judged_suffix);
            i = chain_end + suffix.len();
        } else {
            // One pass over the parsed chain: a badge
            // joiner is never exempt, so each
            // badge-joined segment arms where the shared
            // badge judgement arms the glued spelling,
            // and the final segment judges by tail
            // category whatever joiner spelled the
            // chain. Armed material is advanced past
            // once, so a badge chain flood is linear,
            // not a re-parse per armed segment.
            for idx in 0..segments.len() {
                if idx > 0 {
                    out.push_str(&text[segments[idx - 1].1..segments[idx].0]);
                }
                let badge_armed = idx > 0
                    && joiners[idx - 1].2 == Joiner::Badge
                    && segment(idx) != "redacted"
                    && {
                        let probe = format!("colleague#{}", segment(idx));
                        crabby_redact::supplement::supplement_token(&probe) != probe
                            || !tail_segment_stands(segment(idx))
                    };
                // Every segment judges by the same tail
                // category, whatever its position: a head
                // or intermediate credential-shaped segment
                // (`hunter2 \ menu \ today`,
                // `colleague \ plainsecret \ menu`) arms
                // exactly as in final position, while
                // benign head and intermediate path
                // segments stand exact.
                let tail_armed = segment(idx) != "redacted" && !tail_segment_stands(segment(idx));
                if badge_armed || tail_armed {
                    out.push_str(REDACTED_MARKER);
                } else {
                    out.push_str(segment(idx));
                }
            }
            out.push_str(&judged_suffix);
            i = chain_end + suffix.len();
        }
        // Residue context does not shield the tail
        // behind its residue segments, within the
        // same sentence: a truncated or long
        // spelling (`colleague %5zz zz hunter2`,
        // `colleague &#92zz zz hunter2`,
        // `colleague &b zz hunter2`) or punctuation
        // residue inside the chain
        // (`colleague \ - zz hunter2`) judges through
        // every following residue segment in that
        // sentence without a finite count — one extra
        // filler segment, or any number of them, never
        // launders the credential tail. Each following
        // word segment judges by the same tail
        // category, punctuation and spacing preserved
        // exact, advancing past judged material once
        // so a residue-segment flood is linear.
        //
        // The scan is bounded, and ordinary prose
        // stands exact outside residue context: a
        // spaced punctuation segment or a
        // punctuation-only suffix behind an ordinary
        // benign chain is prose, not residue
        // (`colleague \ menu - report2024`,
        // `colleague \ menu; report2024`,
        // `colleague \ menu. report2024` stand
        // exact), and the scan resets at a sentence
        // or line boundary — clause punctuation glued
        // to the preceding word, or a line break — so
        // prose in the next sentence or line stands
        // exact however it is spelled
        // (`colleague %5zz menu today. report2024`).
        // Spaced punctuation inside the sentence is
        // residue by category and judges through
        // (`colleague %5zz - zz - hunter2`). Benign
        // prose behind a benign segment stands exact
        // (`colleague %5zz menu today`,
        // `colleague \ - menu today`); an ordinary
        // credential-shaped prose word in the same
        // sentence behind residue context (a
        // digit-bearing or key-bearing word in tail
        // position) collapses fail-closed, a flagged
        // benign conflict bounded to that sentence,
        // never excepted by a finite filler count.
        let residue_context = joiners
            .iter()
            .any(|&(_, _, _, _, truncated, long, punct)| truncated || long || punct);
        // Clause punctuation glued to the final
        // segment (`%5zz zz; hunter2`) already ended
        // the sentence before the scan starts.
        let suffix_boundary = !suffix.is_empty()
            && suffix.chars().all(|c| !c.is_alphanumeric())
            && suffix
                .chars()
                .last()
                .is_some_and(|c| !"=&|?#/@\\".contains(c));
        if residue_context && !suffix_boundary {
            let mut cursor = i;
            loop {
                let start = skip_spaces(text, cursor);
                if start >= text.len() {
                    out.push_str(&text[cursor..]);
                    cursor = text.len();
                    break;
                }
                if text[cursor..start]
                    .chars()
                    .any(|c| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
                {
                    // Line boundary: the residue scan
                    // ends and prose on the next line
                    // stands exact.
                    break;
                }
                if !text[start..].starts_with(|c: char| c.is_alphanumeric()) {
                    // Punctuation by category, preserved
                    // exact. Glued to the preceding word
                    // it is clause punctuation and ends
                    // the sentence (`menu. report2024`,
                    // `menu, report2024` stand exact);
                    // spaced, it is a residue segment
                    // and the word behind it judges next.
                    let mut punct_end = start;
                    while punct_end < text.len() {
                        let c = text[punct_end..].chars().next().unwrap_or('\0');
                        if c.is_alphanumeric() || c.is_whitespace() {
                            break;
                        }
                        punct_end += c.len_utf8();
                    }
                    // Assignment/delimiter material
                    // glued to the word is not clause
                    // punctuation; the value behind it
                    // still judges.
                    let glued = start == cursor
                        && !text[start..punct_end]
                            .chars()
                            .any(|c| "=&|?#/@\\".contains(c));
                    out.push_str(&text[cursor..punct_end]);
                    cursor = punct_end;
                    if glued {
                        // Glued clause punctuation: the
                        // scan is bounded to the sentence
                        // it just ended.
                        break;
                    }
                    continue;
                }
                let word_end = word_run(text, start);
                out.push_str(&text[cursor..start]);
                let word = &text[start..word_end];
                if word != "redacted" && !tail_segment_stands(word) {
                    out.push_str(REDACTED_MARKER);
                } else {
                    out.push_str(word);
                }
                cursor = word_end;
            }
            i = cursor;
        }
    }
    out
}

/// Segment chain judgement: no path-shaped exception
/// drops a whole token from shared judgement, and an
/// extra segment does not launder the tail. Each
/// segment judges on its own (the shared token
/// judgement per segment, so a badge shape inside a
/// segment still arms), a credential segment in tail
/// position or any tail behind a credential-key
/// segment arms fail-closed, and the final segment
/// judges by tail category whatever joiner spelled
/// the chain — backslash, slash, or a folded
/// percent/entity/fullwidth spelling — so
/// `colleague\menu\hunter2`, `a\b\c\d\hunter2`, and
/// `colleague/menu/plainsecret` arm in every sink.
/// Benign final segments stand exact by category —
/// ordinary alphabetic, filename, identifier-compound,
/// and combining-mark segments (`path\to\file`,
/// `menu\today\badge`, `spoolsv.exe`,
/// `colleague\cafe\u{301}`, `/bin/app`,
/// `https://host/password-reset`) — while a
/// credential-shaped final segment (digit-bearing,
/// key-bearing, or badge-decorated) arms fail-closed
/// whatever chain spelled it.
fn segment_chain_judgement(token: &str) -> String {
    fn segment_key(segment: &str) -> bool {
        let folded = crabby_redact::supplement::folded_text(segment);
        folded
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|run| !run.is_empty() && crabby_redact::supplement::supplement_bare_key_word(run))
    }
    // Literal segments and joiners.
    let mut segments: Vec<&str> = Vec::new();
    let mut joiners: Vec<char> = Vec::new();
    let mut start = 0usize;
    for (idx, c) in token.char_indices() {
        if matches!(c, '\\' | '/') {
            segments.push(&token[start..idx]);
            joiners.push(c);
            start = idx + c.len_utf8();
        }
    }
    segments.push(&token[start..]);
    if joiners.is_empty() {
        // Folded joiner spelling only (percent,
        // entity, fullwidth slash): judge the folded
        // final segment by the same tail category,
        // preserving the joiner spelling before it.
        // A benign folded tail (`theme%2Fdark`,
        // `colleague%5ctoday`) stands exact as spelled.
        let folded = crabby_redact::supplement::folded_text(token);
        let folded_segments: Vec<&str> = folded.split(['\\', '/']).collect();
        let folded_final = folded_segments
            .last()
            .copied()
            .unwrap_or("")
            .trim_end_matches(['.', ':', '!', ')', ']', '}', '"', '\'']);
        let runs = material_runs(token);
        // Every folded segment judges by the same
        // tail category, whatever its position: a
        // head or intermediate credential-shaped
        // segment behind a folded joiner
        // (`hunter2%5cmenu%5ctoday`,
        // `colleague%5cplainsecret%5cmenu`) arms
        // exactly as its literal twin does. The
        // chain collapses to the marker, preserving
        // only a judged benign suffix behind the
        // final material run.
        let intermediate_armed = folded_segments.len() > 1
            && folded_segments[..folded_segments.len() - 1]
                .iter()
                .any(|segment| {
                    let core = segment
                        .split(['&', ';', ',', '|', '?', '#'])
                        .next()
                        .unwrap_or("")
                        .trim_end_matches(['.', ':', '!', ')', ']', '}', '"', '\'']);
                    !core.is_empty() && core != "redacted" && !tail_segment_stands(core)
                });
        if intermediate_armed {
            let suffix = runs.last().map_or("", |&(_, run_end, _)| &token[run_end..]);
            let mut out = String::with_capacity(token.len());
            out.push_str(REDACTED_MARKER);
            out.push_str(&judge_marker_assignment_items(suffix));
            return out;
        }
        if let Some(&(run_start, run_end, _)) = runs.last() {
            if !folded_final.is_empty()
                && folded_final != "redacted"
                && !tail_segment_stands(folded_final)
            {
                let mut out = String::with_capacity(token.len());
                out.push_str(&token[..run_start]);
                out.push_str(REDACTED_MARKER);
                out.push_str(&judge_marker_assignment_items(&token[run_end..]));
                return out;
            }
        }
        return token.to_string();
    }
    let keys: Vec<bool> = segments.iter().map(|seg| segment_key(seg)).collect();
    let key_arm = (1..segments.len()).find(|&idx| {
        joiners[idx - 1] == '\\'
            && segments[idx].chars().any(|c| c.is_alphanumeric())
            && (keys[idx] || keys[idx - 1])
    });
    let last = segments.len() - 1;
    // Final segment core and suffix: a delimiter
    // suffix behind the tail judges item by item, so
    // a benign assignment survives and a credential
    // item does not.
    let final_segment = segments[last];
    let core_end = final_segment
        .find(['&', ';', ',', '|', '?', '#'])
        .unwrap_or(final_segment.len());
    let core_trimmed =
        final_segment[..core_end].trim_end_matches(['.', ':', '!', ')', ']', '}', '"', '\'']);
    let suffix = &final_segment[core_trimmed.len()..];
    // Every segment judges by the same tail
    // category, whatever its position: a head or
    // intermediate credential-shaped segment
    // (`hunter2\\menu\\today`,
    // `colleague\\plainsecret\\menu`, a compound
    // or filename segment) arms exactly as in
    // final position, while benign head and
    // intermediate path segments stand exact. No
    // drive prefix exempts its intermediates: a
    // digit-bearing ordinary segment behind one
    // (`System32` in a drive-rooted path) collapses
    // fail-closed, a flagged benign conflict pinned
    // armed in the tests.
    fn segment_core<'a>(segment: &'a str) -> (&'a str, &'a str) {
        let core_end = segment
            .find(['&', ';', ',', '|', '?', '#'])
            .unwrap_or(segment.len());
        let core = segment[..core_end].trim_end_matches(['.', ':', '!', ')', ']', '}', '"', '\'']);
        (core, &segment[core.len()..])
    }
    let segment_armed = |idx: usize| -> bool {
        // The drive head itself (`C:`) is ordinary
        // material and stands by the same probe; no
        // position is exempt.
        let (core, _) = segment_core(segments[idx]);
        if core.is_empty() || core == "redacted" {
            return false;
        }
        if assignment_separator(core).is_some() {
            return judge_assignment_item(core) != core;
        }
        !tail_segment_stands(core)
    };
    let judged_segment = |idx: usize| -> String {
        let (core, suffix) = segment_core(segments[idx]);
        if segment_armed(idx) {
            if assignment_separator(core).is_some() {
                let mut out = judge_assignment_item(core);
                out.push_str(&judge_marker_assignment_items(suffix));
                return out;
            }
            let mut out = String::from(REDACTED_MARKER);
            out.push_str(&judge_marker_assignment_items(suffix));
            return out;
        }
        crabby_redact::supplement::supplement_token(segments[idx])
    };
    let prefix = |upto: usize| -> String {
        let mut out = String::new();
        for idx in 0..upto {
            if idx > 0 {
                out.push(joiners[idx - 1]);
            }
            out.push_str(&judged_segment(idx));
        }
        if upto > 0 {
            out.push(joiners[upto - 1]);
        }
        out
    };
    if let Some(idx) = key_arm {
        if idx < last {
            let mut out = prefix(idx);
            out.push_str(REDACTED_MARKER);
            return out;
        }
    }
    if !core_trimmed.is_empty() && core_trimmed != "redacted" {
        if assignment_separator(core_trimmed).is_some() {
            let judged_core = judge_assignment_item(core_trimmed);
            if judged_core != core_trimmed {
                let mut out = prefix(last);
                out.push_str(&judged_core);
                out.push_str(&judge_marker_assignment_items(suffix));
                return out;
            }
        } else if !tail_segment_stands(core_trimmed) {
            let mut out = prefix(last);
            out.push_str(REDACTED_MARKER);
            out.push_str(&judge_marker_assignment_items(suffix));
            return out;
        }
    }
    if key_arm.is_some() {
        let mut out = prefix(last);
        out.push_str(REDACTED_MARKER);
        out.push_str(&judge_marker_assignment_items(suffix));
        return out;
    }
    if (0..last).any(|idx| segment_armed(idx)) {
        // A head or intermediate segment armed while the
        // final segment stands: judge the whole
        // chain segment by segment, preserving
        // benign segments and a benign suffix exact.
        let mut out = prefix(last);
        out.push_str(&judged_segment(last));
        return out;
    }
    // No segment armed: the chain stands exact as
    // spelled, query suffix included
    // (`https://host/x?q=pass%77ord`).
    token.to_string()
}

/// Credential-key join judgement for the joiner
/// categories the shared token judgement keeps
/// whole: bracket/quote glyphs joining a key word
/// to its tail (`password(badge)`,
/// `password\"badge\"`, `password[badge]`) and a
/// slash join (`password/badge`) arm the tail
/// segment, while an ordinary head keeps its
/// bracketed neighbour exact (`colleague(badge)`,
/// `theme(dark)`) and identifier/assignment/list
/// joiners keep their standing categories
/// (`password-menu`, `q=password`). An ordinary
/// bracketed tail behind a key word
/// (`password(menu)`) arms fail-closed, a flagged
/// benign conflict.
fn key_join_judgement(token: &str) -> String {
    let mut i = 0usize;
    while i < token.len() {
        let c = token[i..].chars().next().unwrap_or('\0');
        if !c.is_alphanumeric() {
            i += c.len_utf8();
            continue;
        }
        let start = i;
        while i < token.len() && token[i..].starts_with(|c: char| c.is_alphanumeric()) {
            i += token[i..].chars().next().map_or(1, char::len_utf8);
        }
        let folded = crabby_redact::supplement::folded_text(&token[start..i]);
        if !crabby_redact::supplement::supplement_bare_key_word(&folded) {
            continue;
        }
        // Joiner run after the key word, then tail
        // material: arm the tail unless the joiner is
        // an ordinary category (assignment, userinfo,
        // query/list delimiter, identifier joiner).
        let mut j = i;
        let mut ordinary = false;
        while j < token.len() {
            let jc = token[j..].chars().next().unwrap_or('\0');
            if jc.is_alphanumeric() || jc.is_whitespace() {
                break;
            }
            if matches!(
                jc,
                '=' | ':' | '@' | '?' | '&' | ';' | ',' | '|' | '-' | '_' | '.' | '%'
            ) {
                ordinary = true;
            }
            j += jc.len_utf8();
        }
        if j == i || ordinary || j >= token.len() {
            continue;
        }
        let mut k = j;
        while k < token.len() && token[k..].starts_with(|c: char| c.is_alphanumeric()) {
            k += token[k..].chars().next().map_or(1, char::len_utf8);
        }
        if k > j && &token[j..k] != "redacted" {
            let mut out = String::with_capacity(token.len());
            out.push_str(&token[..j]);
            out.push_str(REDACTED_MARKER);
            out.push_str(&token[k..]);
            return out;
        }
    }
    token.to_string()
}

/// Does a tail segment stand on its own by category?
/// The one probe for every tail position — final
/// segment of a chain, spaced joiner tail, assignment
/// value behind a marker, restored query value,
/// userinfo tail — so the same material arms
/// identically in every sink. The tail material
/// judges generatively, not by single-run shape: an
/// identifier joiner or a key prefix/suffix letter
/// does not launder it, so `hunter-2`, `hunter_2`,
/// `plain-secret`, `secretplain`, and
/// `plainsecretx` arm exactly as `hunter2` and
/// `plainsecret` do. Ordinary alphabetic, numeric,
/// filename, identifier-compound, and combining-mark
/// segments stand exact (`dark`, `2`, `menu`,
/// `today`, `badge`, `spoolsv.exe`, `file.txt`,
/// `password-reset`, `token-ring`,
/// `cafe\u{301}`). Flagged benign conflicts, armed
/// fail-closed and pinned, not excepted: an ordinary
/// digit-bearing filename tail with no extension
/// (`file2`, `report2024`, `report2024.txt`), a tail over the bounded
/// length, and an ordinary glued word carrying a key
/// run (`secretary`, `keyboard`) collapse in tail
/// position, while they stand as ordinary prose
/// tokens. A badge joiner itself is never exempt:
/// `colleague#today` arms in the shared judgement
/// while the path-joiner twin `colleague\\today`
/// stands. Bounded: a long tail is not a benign
/// candidate, and the key scan is over the bounded
/// material only.
fn tail_segment_stands(core: &str) -> bool {
    let folded = crabby_redact::supplement::folded_text(core);
    if folded.len() > 64 {
        return false;
    }
    let runs: Vec<&str> = folded
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|run| !run.is_empty())
        .collect();
    if runs.is_empty() {
        return true;
    }
    // Filename category: an alphabetic stem and an
    // alphabetic extension stand exact
    // (`spoolsv.exe`, `file.txt`). A digit-bearing
    // or key-bearing stem is credential-shaped
    // tail material in every sink, chain, spaced,
    // marker, restore, and userinfo alike
    // (`hunter2.txt` arms as `@hunter2.example`
    // does); an ordinary digit-bearing filename
    // (`report2024.txt`) collapses fail-closed, a
    // flagged benign conflict pinned armed.
    let filename = folded.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (2..=8).contains(&ext.len())
            && ext.chars().all(|c| c.is_ascii_alphabetic())
            && stem
                .chars()
                .all(|c| c.is_ascii_alphabetic() || matches!(c, '-' | '_' | '.'))
            && !stem
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|run| !run.is_empty())
                .any(|run| {
                    (0..run.len()).any(|start| {
                        (start + 3..=run.len()).any(|end| {
                            crabby_redact::supplement::supplement_bare_key_word(&run[start..end])
                        })
                    })
                })
    });
    if filename {
        return true;
    }
    // Identifier-compound category: a key head
    // joined by identifier joiners to ordinary
    // alphabetic runs (`password-reset`,
    // `token-ring`) stands exact. A key run in any
    // other position, or glued to other material,
    // is credential material below.
    let identifier_compound = runs.len() > 1
        && folded
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && crabby_redact::supplement::supplement_bare_key_word(runs[0])
        && runs[1..]
            .iter()
            .all(|run| run.chars().all(|c| c.is_ascii_alphabetic()))
        && !runs[1..].iter().any(|run| {
            // A key run anywhere in a following run,
            // glued to other letters or not
            // (`password-plainsecret`,
            // `password-secretplain`), is credential
            // material, not an identifier compound:
            // the same judgement in chain, spaced,
            // marker, restore, and userinfo sinks.
            (0..run.len()).any(|start| {
                (start + 3..=run.len()).any(|end| {
                    crabby_redact::supplement::supplement_bare_key_word(&run[start..end])
                })
            })
        });
    if identifier_compound {
        return true;
    }
    // Material across identifier joiners: letters
    // and digits in the same tail material arm
    // (`hunter-2` as `hunter2`), and a key run
    // anywhere in the material, at any position
    // with any letters around it (`plain-secret`,
    // `secretplain`, `plainsecretx`), arms.
    let material: String = runs.concat();
    if material.chars().any(|c| c.is_ascii_alphabetic())
        && material.chars().any(|c| c.is_ascii_digit())
    {
        return false;
    }
    if (0..material.len()).any(|start| {
        (start + 3..=material.len())
            .any(|end| crabby_redact::supplement::supplement_bare_key_word(&material[start..end]))
    }) {
        return false;
    }
    // Badge decoration on the segment arms where the
    // shared badge judgement arms it.
    let badge_decorated = folded.chars().any(|c| {
        !c.is_alphanumeric()
            && !matches!(
                c,
                '-' | '_'
                    | '.'
                    | '/'
                    | '\\'
                    | '='
                    | ':'
                    | '@'
                    | '?'
                    | '&'
                    | ';'
                    | ','
                    | '|'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '"'
                    | '\''
            )
    });
    if badge_decorated {
        let probe = format!("colleague\\{core}");
        return crabby_redact::supplement::supplement_token(&probe) == probe;
    }
    true
}

/// Material runs of `text` in the folded view, with
/// their byte spans in the original: a run is a
/// supplement key word by category, whatever joiner,
/// separator, badge, or encoding spelled the item
/// around it.
fn material_runs(text: &str) -> Vec<(usize, usize, bool)> {
    let mut runs = Vec::new();
    let mut i = 0usize;
    while i < text.len() {
        let c = text[i..].chars().next().unwrap_or('\0');
        if !c.is_alphanumeric() {
            i += c.len_utf8();
            continue;
        }
        let start = i;
        while i < text.len() && text[i..].starts_with(|c: char| c.is_alphanumeric()) {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
        let folded = crabby_redact::supplement::folded_text(&text[start..i]);
        let key = crabby_redact::supplement::supplement_bare_key_word(&folded);
        runs.push((start, i, key));
    }
    runs
}

/// Assignment separator category in an item: plain,
/// fullwidth, or percent-encoded equals/colon,
/// wherever it stands. Returns the key end and the
/// value start.
fn assignment_separator(item: &str) -> Option<(usize, usize)> {
    let bytes = item.as_bytes();
    let mut i = 0usize;
    while i < item.len() {
        let c = item[i..].chars().next().unwrap_or('\0');
        if matches!(c, '=' | ':' | '\u{ff1d}' | '\u{ff1a}') {
            return Some((i, i + c.len_utf8()));
        }
        if c == '%'
            && i + 2 < item.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let byte = u8::from_str_radix(&item[i + 1..i + 3], 16).unwrap_or(b'%');
            if matches!(byte, b'=' | b':') {
                return Some((i, i + 3));
            }
        }
        i += c.len_utf8();
    }
    None
}

/// Judge one assignment item by category, not by
/// separator spelling or value charset: a credential
/// key segment anywhere in the key, a credential
/// segment pair inside the value (an extra segment
/// before it does not launder the tail), or a
/// credential-shaped value segment behind badge,
/// quote, or delimiter decoration arms the value,
/// however ordinary the item key. Benign assignments
/// (`y=dark`, `y="a|b"`, `theme=dark`) stand exact;
/// an ordinary value behind a credential key arms
/// fail-closed, a flagged benign conflict.
fn judge_assignment_item(item: &str) -> String {
    let Some((key_end, value_start)) = assignment_separator(item) else {
        // No assignment separator: a credential segment
        // with material behind it (badge join, segment
        // chain) arms its tail; a genuine path segment
        // chain carrying no credential segment stands
        // exact.
        let runs = material_runs(item);
        if let Some(&(_, end, _)) = runs
            .iter()
            .find(|&&(start, _, key)| key && (start > 0 || runs.len() > 1))
            .filter(|&&(_, end, _)| item[end..].chars().any(|c| c.is_alphanumeric()))
        {
            let mut out = String::with_capacity(item.len());
            out.push_str(&item[..end]);
            // Preserve the joiner spelling, arm the tail.
            let tail = item[end..]
                .find(|c: char| c.is_alphanumeric())
                .map_or(item.len(), |pos| end + pos);
            out.push_str(&item[end..tail]);
            out.push_str(REDACTED_MARKER);
            return out;
        }
        return item.to_string();
    };
    let key = &item[..key_end];
    let value = &item[value_start..];
    if value.is_empty() || value == REDACTED_MARKER {
        return item.to_string();
    }
    let key_is_credential = material_runs(key).iter().any(|&(_, _, key)| key);
    if !key_is_credential {
        // Credential segment pair inside the value:
        // arm only its tail, preserving the benign
        // segments before it.
        let runs = material_runs(value);
        for &(start, end, key) in &runs {
            if key && value[end..].chars().any(|c| c.is_alphanumeric()) {
                if let Some((_, tail_start)) = assignment_separator(&value[start..]) {
                    let mut out = String::with_capacity(item.len());
                    out.push_str(&item[..value_start + start + tail_start]);
                    out.push_str(REDACTED_MARKER);
                    return out;
                }
                // Badge/segment join behind the key
                // segment arms the following material.
                let tail = value[end..]
                    .find(|c: char| c.is_alphanumeric())
                    .map_or(value.len(), |pos| end + pos);
                if tail < value.len() {
                    let mut out = String::with_capacity(item.len());
                    out.push_str(&item[..value_start + tail]);
                    out.push_str(REDACTED_MARKER);
                    return out;
                }
            }
        }
        // Credential-shaped value segment, whatever
        // badge, quote, or delimiter decoration wraps
        // it: every material segment must stand on
        // its own under the shared badge judgement.
        // The whole value material judges as one
        // tail, not run by run: an identifier joiner
        // does not launder it (`y=hunter-2`,
        // `y=plain-secret` behind a marker or in
        // restore), exactly as the final segment of
        // a chain judges.
        let benign = tail_segment_stands(value.trim_matches(['"', '\'']))
            && runs
                .iter()
                .all(|&(start, end, _)| tail_segment_stands(&value[start..end]));
        if benign {
            return item.to_string();
        }
    }
    // Arm the whole value, preserving a closed quote
    // wrapper around the marker.
    let mut out = String::with_capacity(item.len());
    out.push_str(&item[..value_start]);
    let quoted = value.len() >= 2
        && matches!(value.as_bytes()[0], b'"' | b'\'')
        && value.as_bytes()[value.len() - 1] == value.as_bytes()[0];
    if quoted {
        out.push(value.chars().next().unwrap_or('"'));
        out.push_str(REDACTED_MARKER);
        out.push(value.chars().next().unwrap_or('"'));
    } else {
        out.push_str(REDACTED_MARKER);
    }
    out
}

/// Judge items behind a marker: a credential-shaped
/// value behind a credential
/// (`password\badge&y=plainsecret`, reaching the
/// shared pass with the badge tail already marked)
/// must not stand merely because its own key is
/// ordinary, a planted marker must not shield an
/// ordinary-key credential assignment
/// (`[redacted]&y=hunter2`, percent/fullwidth
/// separator twins), and a userinfo-shaped tail
/// behind the marker (`[redacted]@hunter2`, from
/// `password\badge&y=a@hunter2`) arms by the same
/// tail probe, while a documented host tail
/// (`[redacted]@host`, a dotted host, `localhost`)
/// and benign assignments (`[redacted]&y=2`) stand
/// exact. Items split by delimiter category
/// (quote-aware, so a quoted delimiter stays inside
/// its value) and judge by separator/value category,
/// not spelling; item verdicts are cached, so a
/// many-item marker token judges in linear time.
fn judge_marker_assignment_items(segment: &str) -> String {
    fn judge_item(item: &str) -> String {
        if item.starts_with('@') {
            // Userinfo tail chain judges iteratively,
            // advancing past each judged core once: a
            // repeated `@hunter2@hunter2…` chain is
            // linear, never a suffix rescan per item.
            // A documented host tail stands exact by
            // label category (`@host`, `@host.example`,
            // `@localhost`); a credential-shaped label
            // does not hide behind the dot exemption
            // (`@hunter2.example`, `@Hunter-2` arm).
            let mut out = String::with_capacity(item.len());
            let mut rest = item;
            loop {
                let Some(tail) = rest.strip_prefix('@') else {
                    out.push_str(&judge_marker_assignment_items(rest));
                    return out;
                };
                let core_end = tail
                    .find(['&', ';', ',', '|', '?', '#', '/', '\\', '@'])
                    .unwrap_or(tail.len());
                let core =
                    tail[..core_end].trim_end_matches(['.', ':', '!', ')', ']', '}', '"', '\'']);
                let host_tier = core.eq_ignore_ascii_case("localhost")
                    || (!core.is_empty()
                        && core
                            .split('.')
                            .all(|label| !label.is_empty() && tail_segment_stands(label)));
                out.push('@');
                if core.is_empty() || core == "redacted" || host_tier {
                    out.push_str(core);
                } else {
                    out.push_str(REDACTED_MARKER);
                }
                rest = &tail[core.len()..];
                if rest.is_empty() {
                    return out;
                }
                if !rest.starts_with('@') {
                    out.push_str(&judge_marker_assignment_items(rest));
                    return out;
                }
            }
        }
        let judged = judge_assignment_item(item);
        if judged != item || assignment_separator(item).is_some() {
            return judged;
        }
        // Bare item behind the marker: the tail probe
        // decides, preserving leading/trailing
        // punctuation around the material core.
        let core_start = item
            .find(|c: char| c.is_alphanumeric())
            .unwrap_or(item.len());
        let core_end = item
            .rfind(|c: char| c.is_alphanumeric())
            .map_or(core_start, |pos| {
                pos + item[pos..].chars().next().map_or(1, char::len_utf8)
            });
        let core = &item[core_start..core_end];
        if core.is_empty() || core == "redacted" || tail_segment_stands(core) {
            return item.to_string();
        }
        let mut out = String::with_capacity(item.len());
        out.push_str(&item[..core_start]);
        out.push_str(REDACTED_MARKER);
        out.push_str(&item[core_end..]);
        out
    }
    let mut verdicts: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
    fn judge_cached<'a>(
        item: &'a str,
        verdicts: &mut std::collections::HashMap<&'a str, String>,
    ) -> String {
        verdicts
            .entry(item)
            .or_insert_with(|| judge_item(item))
            .clone()
    }
    let mut out = String::with_capacity(segment.len());
    let mut item_start = 0usize;
    let mut quote: Option<char> = None;
    let mut i = 0usize;
    while i < segment.len() {
        let c = segment[i..].chars().next().unwrap_or('\0');
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if matches!(c, '"' | '\'') => quote = Some(c),
            None if matches!(c, '&' | ';' | ',' | '|' | '?' | '#') => {
                let item = &segment[item_start..i];
                out.push_str(&judge_cached(item, &mut verdicts));
                out.push(c);
                item_start = i + c.len_utf8();
            }
            None => {}
        }
        i += c.len_utf8();
    }
    let item = &segment[item_start..];
    out.push_str(&judge_cached(item, &mut verdicts));
    out
}

/// Credential-key assignment judgement over text,
/// across token spacing: a supplement key word in
/// credential position (segment chain, list item,
/// nested assignment) or behind an explicit
/// assignment/badge separator arms its value,
/// whatever separator category spelled it — plain,
/// fullwidth, spaced, star-badge, bracket, or a
/// quoted delimiter-carrying value. An extra segment
/// before the key (`colleague\\menu\\password …`)
/// does not launder the tail, and a marker before
/// the item does not shield it. Ordinary prose and
/// config neighbours stand exact: a plain-space
/// value arms only behind a segment join, identifier
/// joiners keep their standing category
/// (`password-menu`), and a credential word standing
/// as an ordinary value (`q=password`) carries no
/// tail. One linear scan.
fn key_assignment_judgement(text: &str) -> String {
    fn skip_spaces(text: &str, mut i: usize) -> usize {
        while i < text.len() && text[i..].starts_with(|c: char| c.is_whitespace()) {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
        i
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < text.len() {
        let c = text[i..].chars().next().unwrap_or('\0');
        if !c.is_alphanumeric() {
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        let start = i;
        while i < text.len() && text[i..].starts_with(|c: char| c.is_alphanumeric()) {
            i += text[i..].chars().next().map_or(1, char::len_utf8);
        }
        let folded = crabby_redact::supplement::folded_text(&text[start..i]);
        if !crabby_redact::supplement::supplement_bare_key_word(&folded) {
            out.push_str(&text[start..i]);
            continue;
        }
        // Credential position: segment join, list
        // delimiter, nested assignment, quote, or
        // bracket immediately before the key word.
        let prev = text[..start].trim_end().chars().next_back();
        let segment_join = prev == Some('\\');
        let credential_position = matches!(
            prev,
            None | Some('\\' | '&' | ';' | ',' | '|' | '=' | ':' | '"' | '\'' | '(' | '[' | '{')
        );
        // Separator category after the key word.
        let after_spaces = skip_spaces(text, i);
        let spaced = after_spaces > i;
        let mut value_at = None;
        if after_spaces < text.len() {
            let sep = text[after_spaces..].chars().next().unwrap_or('\0');
            if matches!(
                sep,
                '=' | ':'
                    | '\u{ff1d}'
                    | '\u{ff1a}'
                    | '\u{2606}'
                    | '\u{2605}'
                    | '('
                    | '['
                    | '{'
                    | '<'
                    | '"'
                    | '\''
                    | '/'
                    | '\\'
            ) {
                // Explicit separator, optionally spaced
                // on either side; a repeated separator
                // run is the same assignment.
                let mut j = after_spaces;
                while j < text.len() {
                    let jc = text[j..].chars().next().unwrap_or('\0');
                    if matches!(jc, '=' | ':' | '\u{ff1d}' | '\u{ff1a}') {
                        j += jc.len_utf8();
                        j = skip_spaces(text, j);
                    } else {
                        break;
                    }
                }
                if j == after_spaces {
                    j = after_spaces + sep.len_utf8();
                }
                value_at = Some(skip_spaces(text, j));
            } else if spaced && segment_join && sep.is_alphanumeric() {
                // Segment-chain key with a plain-space
                // value: the tail segment of the chain.
                value_at = Some(after_spaces);
            }
        }
        let Some(mut value_start) = value_at else {
            out.push_str(&text[start..i]);
            continue;
        };
        // A glued explicit separator arms wherever
        // the key stands; a spaced separator arms
        // only in credential position or at text
        // start, keeping ordinary prose neighbours
        // exact.
        if spaced && !credential_position && start > 0 {
            out.push_str(&text[start..i]);
            continue;
        }
        // Value span: optional badge decoration, an
        // optional closed quote around the whole
        // value, material, trailing badge decoration.
        let mut quote = None;
        if value_start < text.len() {
            let vc = text[value_start..].chars().next().unwrap_or('\0');
            if matches!(vc, '"' | '\'') {
                quote = Some(vc);
                value_start += vc.len_utf8();
            }
        }
        // An auth scheme word is context, not credential
        // material: `Authorization: Bearer …` arms the
        // token behind the scheme, keeping the scheme.
        let mut material_start = value_start;
        if quote.is_none() {
            let scheme_end = {
                let mut j = value_start;
                while j < text.len() && text[j..].starts_with(|c: char| c.is_alphanumeric()) {
                    j += text[j..].chars().next().map_or(1, char::len_utf8);
                }
                j
            };
            let scheme = crabby_redact::supplement::folded_text(&text[value_start..scheme_end]);
            if matches!(scheme.as_str(), "bearer" | "basic" | "digest") {
                let next = skip_spaces(text, scheme_end);
                if next > scheme_end && text[next..].starts_with(REDACTED_MARKER) {
                    // Scheme plus an already-redacted
                    // token stands exact.
                    out.push_str(&text[start..i]);
                    continue;
                }
                if next > scheme_end
                    && next < text.len()
                    && text[next..].starts_with(|c: char| c.is_alphanumeric())
                {
                    material_start = next;
                }
            }
        }
        let mut j = material_start;
        while j < text.len() {
            let jc = text[j..].chars().next().unwrap_or('\0');
            if jc.is_alphanumeric()
                || matches!(jc, '-' | '_' | '.' | '\u{2606}' | '\u{2605}')
                || (quote.is_some() && jc != quote.unwrap_or('"'))
            {
                if quote.is_some() && jc.is_whitespace() {
                    break;
                }
                j += jc.len_utf8();
            } else {
                break;
            }
        }
        // Trim trailing identifier joiners back to
        // material; badge decoration stays armed.
        let mut value_end = j;
        while value_end > material_start
            && matches!(text[..value_end].chars().next_back(), Some('-' | '_' | '.'))
        {
            value_end -= 1;
        }
        if value_end == material_start
            || &text[material_start..value_end] == "redacted"
            || !text[material_start..value_end]
                .chars()
                .any(|c| c.is_alphanumeric())
        {
            out.push_str(&text[start..i]);
            continue;
        }
        out.push_str(&text[start..material_start]);
        out.push_str(REDACTED_MARKER);
        i = value_end;
    }
    out
}

fn shared_supplement_token(token: &str) -> String {
    if token.contains(REDACTED_MARKER) {
        // Judge the non-marker segments either side of
        // every marker and reassemble: the marker stands,
        // the material around it does not inherit its
        // standing. Segments contain no marker, so this
        // recurses once and stays linear in token length.
        return token
            .split(REDACTED_MARKER)
            .enumerate()
            .map(|(idx, segment)| {
                // A userinfo tail behind the marker
                // judges by host-label category in the
                // marker items below, not as a bare
                // token: `@host.example` stands exact,
                // `@hunter2.example` arms.
                let judged = if idx > 0 && segment.starts_with('@') {
                    segment.to_string()
                } else {
                    shared_supplement_token(segment)
                };
                if idx == 0 {
                    judged
                } else {
                    judge_marker_assignment_items(&judged)
                }
            })
            .collect::<Vec<_>>()
            .join(REDACTED_MARKER);
    }
    // Gate: a supplement-key segment in the folded token,
    // or badge/entity/encoded material the shared token
    // judgement folds before judging. A plain generic
    // assignment (`monkey=banana`) and ordinary path or
    // option tokens carry neither and stand untouched.
    let folded = crabby_redact::supplement::folded_text(token);
    // A key segment gates only in key position: material
    // follows it in the token. A credential word standing
    // as an ordinary assignment value (`q=password`)
    // carries no tail to judge and stands.
    let key_segment = {
        let bytes = folded.as_bytes();
        let mut i = 0;
        let mut found = false;
        while i < bytes.len() {
            if !bytes[i].is_ascii_alphanumeric() {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            if crabby_redact::supplement::supplement_bare_key_word(&folded[start..i])
                && folded[i..].chars().any(|c| c.is_alphanumeric())
            {
                found = true;
                break;
            }
        }
        found
    };
    // Badge material is a punctuation/symbol glyph
    // joining material segments, judged by category on
    // the folded view, so literal, percent-encoded, and
    // entity spellings of the same glyph gate alike
    // (`colleague#…`, `colleague%23…`, `colleague&#35;…`,
    // `colleague★…`): the shared judgement arms the
    // ASCII badge joins (`# $ ) * > \ ] ^ \` }`) exactly
    // as it arms the non-ASCII ones, and benign badge
    // neighbours (`colleague#menu`, `theme#dark`) stand
    // in that judgement. The ordinary glyph categories
    // are not badges: assignment separators (`=`/`:` —
    // the generic-assignment carve-out, `monkey=banana`),
    // path/userinfo (`/`/`@`), query/list delimiters
    // (`?`/`&`/`;`/`,`/`|`), and identifier joiners
    // (`-`/`_`/`.`). A backslash is badge material
    // in every token, path-shaped or not: no finite
    // local exception drops a whole token from
    // shared judgement. Path-shaped tokens judge
    // segment by segment below, so genuine path
    // segments stand exact while a credential
    // segment arms. An accented or percent-encoded
    // letter folds to word material, not a badge
    // (`café=…`, `monk%65y=banana`).
    let badge_material = folded.chars().any(|c| {
        !c.is_alphanumeric()
            && !c.is_whitespace()
            && !matches!(
                c,
                '=' | ':' | '/' | '@' | '?' | '&' | ';' | ',' | '|' | '-' | '_' | '.'
            )
    });
    // A segment chain gates on its joiner category
    // alone: the final segment tail judgement applies
    // whatever joiner spelled the chain, literal or
    // folded percent/entity/fullwidth spelling.
    let path_chain = folded.contains(['\\', '/']);
    if !key_segment && !badge_material && !path_chain {
        return token.to_string();
    }
    if token.chars().take(65_537).count() > 65_536 {
        return REDACTED_MARKER.to_string();
    }
    let judged = if path_chain {
        segment_chain_judgement(token)
    } else {
        crabby_redact::supplement::supplement_token(token)
    };
    let judged = key_join_judgement(&judged);
    if judged == token || !judged.ends_with(REDACTED_MARKER) {
        return judged;
    }
    // Restore benign query assignments the shared token
    // judgement consumed behind the credential value
    // (`token=…&y=2`): an assignment item with an
    // ordinary key and a single material value stands on
    // its own, exactly as the marker-residue judgement
    // already rules behind a planted marker. A bare item,
    // a credential-key item, or a value carrying a
    // delimiter is not restored. Only an item the shared
    // judgement actually consumed as a benign assignment
    // resurrects: when the judged output still carries
    // the item's assignment head, the judgement retained
    // and judged that item itself — a quoted value it
    // consumed (`&y="plainsecret"` judged to
    // `&y="[redacted]`) must never come back through the
    // restore. Restored items and judged heads are
    // tracked in sets, so a many-distinct-items token
    // restores in linear time, not by rescanning the
    // output per item.
    fn assignment_item(item: &str) -> Option<(&str, &str)> {
        // Assignment separator category: plain,
        // fullwidth, or percent-encoded equals/colon.
        assignment_separator(item)
            .map(|(key_end, value_start)| (&item[..key_end], &item[value_start..]))
    }
    let judged_heads: std::collections::HashSet<String> = judged
        .split('&')
        .skip(1)
        .filter_map(|item| assignment_item(item).map(|(key, _)| key.to_string()))
        .collect();
    let mut restored_items: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut value_verdicts: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    let mut restored = judged;
    for item in token.split('&').skip(1) {
        let Some((key, value)) = assignment_item(item) else {
            continue;
        };
        if judged_heads.contains(key) || !restored_items.insert(item) {
            continue;
        }
        let ordinary_key = !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && !material_runs(key).iter().any(|&(_, _, key)| key);
        // A restored item must stand whole under the
        // category item judgement: a credential key
        // segment, a credential segment pair inside
        // the value, or a credential-shaped value
        // segment behind badge, quote, or delimiter
        // decoration (`&y=plainsecret`, a star-wrapped
        // or quoted-delimiter twin) is not a benign
        // assignment, however ordinary its key and
        // whatever separator spelled it. Verdicts are
        // cached per value behind an ordinary key, so
        // the distinct-items flood stays linear.
        let benign_item = ordinary_key
            && *value_verdicts
                .entry(value.to_string())
                .or_insert_with(|| judge_assignment_item(item) == item);
        if ordinary_key && !value.is_empty() && benign_item {
            restored.push('&');
            restored.push_str(item);
        }
    }
    restored
}

/// Services-local supplemental auth-shape redaction:
/// Digest auth parameters (`nonce=`/`opaque=` are not
/// credential keys in the foundation, so a Digest header
/// leaked its nonce/opaque after the scheme word consumed
/// the one redaction), bare JWTs cut before the second
/// dot, and URL authority userinfo cut before the `@`.
fn redact_auth_supplement_local(text: &str) -> String {
    fn is_word_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
    }
    let bytes = text.as_bytes();
    let lower: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    // Digest context is not only forward from the scheme word:
    // bare fragments (`username=…, nonce=…`), params before the
    // scheme, JSON, and the challenge/info headers are the same
    // credential exchange. Presence of an unconditional param
    // or an auth header puts the whole window in Digest context
    // (fail-closed: a stray `nonce` mention may over-redact a
    // neighbouring username, never under-redact).
    let lower_text = String::from_utf8_lossy(&lower);
    let mut digest_from = [
        "authentication-info",
        "www-authenticate",
        "proxy-authenticate",
        "proxy-authorization",
        "nonce",
        "cnonce",
        "opaque",
        "nextnonce",
        "rspauth",
    ]
    .iter()
    .any(|m| lower_text.contains(m));
    while i < bytes.len() {
        // JWT: `eyJ...` base64url token with at least one dot.
        // The shared redactor needs two dots; a cap/window cut
        // before the second dot leaked header+payload prefix.
        // Case-insensitive-ish on the `eyJ` head (`EYJ...`,
        // `eyj...` are the same shape to a downstream decoder
        // that lower-cases, and a planted case flip must not
        // shield it), and a parenthesised/bracketed/quoted JWT
        // counts: only a word byte directly before the head
        // (a longer slug containing it) disqualifies it.
        if lower[i..].starts_with(b"eyj") && (i == 0 || !is_word_byte(bytes[i - 1])) {
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b'_' | b'.'))
            {
                j += 1;
            }
            let token = &text[i..j];
            let mut segments = token.split('.');
            let head = segments.next().unwrap_or("");
            let payload = segments.next().unwrap_or("");
            if head.len() >= 8 && payload.len() >= 4 {
                out.push_str(REDACTED_MARKER);
                i = j;
                continue;
            }
        }
        // URL authority userinfo, terminated or cut: after
        // `scheme://`, an authority containing `:` is userinfo
        // even when the `@` is past the window
        // (`https://user:hunter2`). Port exception, documented:
        // a purely numeric tail is kept only when it is a
        // plausible port (<= 65535, no leading zero) on a
        // host-shaped authority (dotted host, `localhost`, or a
        // bracketed literal) with no `@` — `example.com:8080`
        // and `localhost:8080` are host:port, while
        // `user:123456` (single label, numeric tail, no `@`)
        // is a cut numeric password and redacts, as does any
        // `user:pass@host` whatever the password's shape.
        if text[i..].starts_with("://") {
            let auth_start = i + 3;
            let mut auth_end = auth_start;
            while auth_end < bytes.len()
                && bytes[auth_end] > b' '
                && !matches!(
                    bytes[auth_end],
                    b'/' | b'?'
                        | b'#'
                        | b'"'
                        | b'\''
                        | b'<'
                        | b'>'
                        | b'`'
                        | b','
                        | b';'
                        | b')'
                        | b'}'
                )
            {
                auth_end += 1;
            }
            let authority = &text[auth_start..auth_end];
            // Bracketed host with no userinfo (`[::1]:8080`):
            // its colons are address/port, never userinfo.
            let bracketed_host = authority.starts_with('[')
                && authority
                    .find(']')
                    .is_some_and(|close| !authority[..close].contains('@'));
            if !bracketed_host {
                if let Some(at) = authority.rfind('@') {
                    let userinfo = &authority[..at];
                    if let Some(colon) = userinfo.find(':') {
                        let (user, pass) = (&userinfo[..colon], &userinfo[colon + 1..]);
                        if !user.is_empty() && !pass.is_empty() {
                            out.push_str("://[redacted]");
                            out.push_str(&authority[at..]);
                            i = auth_end;
                            continue;
                        }
                    }
                } else if let Some(colon) = authority.find(':') {
                    let (user, pass) = (&authority[..colon], &authority[colon + 1..]);
                    let numeric = !pass.is_empty() && pass.bytes().all(|b| b.is_ascii_digit());
                    let host_shaped = user.contains('.') || user.eq_ignore_ascii_case("localhost");
                    let port_exception = numeric
                        && host_shaped
                        && pass.len() <= 5
                        && !(pass.len() > 1 && pass.starts_with('0'))
                        && pass.parse::<u32>().is_ok_and(|p| p <= 65535);
                    if !user.is_empty() && !pass.is_empty() && !port_exception {
                        out.push_str("://[redacted]");
                        i = auth_end;
                        continue;
                    }
                }
            }
        }
        // Digest scheme word: its auth-param values redact for
        // the rest of the window (see the param parse below).
        if lower[i..].starts_with(b"digest")
            && (i == 0 || !is_word_byte(bytes[i - 1]))
            && bytes.get(i + 6).is_none_or(|b| !is_word_byte(*b))
        {
            digest_from = true;
            out.push_str(&text[i..i + 6]);
            i += 6;
            continue;
        }
        // Auth-param assignment. The secret-bearing Digest
        // params (`nonce`, `cnonce`, `opaque`, `response`)
        // redact as params anywhere — a bare `nonce=...`
        // fragment, a query string, a header tail with the
        // scheme word cut off — not only after `Digest`. The
        // remaining Digest params (username/realm/uri/qop/…)
        // redact only in Digest context, where they are part
        // of the credential exchange.
        if (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let key_start = i;
            while i < bytes.len() && is_word_byte(bytes[i]) {
                i += 1;
            }
            let key = &lower[key_start..i];
            // Unknown auth scheme (`Proxy-Authorization:
            // Negotiate <token>`): the shared redactor consumes
            // the scheme word as the header value and leaves the
            // token standing as a benign tail. Keep header +
            // scheme, redact the rest of the line. Known schemes
            // keep their existing handling (Digest params above,
            // Basic/Bearer value in the shared redactor).
            if key.ends_with(b"authorization")
                || key.ends_with(b"authenticate")
                || key == b"authentication-info"
            {
                let mut j = i;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    let scheme_start = j;
                    while j < bytes.len() && is_word_byte(bytes[j]) {
                        j += 1;
                    }
                    let scheme = &lower[scheme_start..j];
                    if !scheme.is_empty()
                        && !matches!(scheme, b"basic" | b"bearer" | b"digest" | b"token")
                    {
                        let mut k = j;
                        while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                            k += 1;
                        }
                        if k < bytes.len() && bytes[k] != b'\n' {
                            out.push_str(&text[key_start..j]);
                            out.push(' ');
                            out.push_str(REDACTED_MARKER);
                            while k < bytes.len() && bytes[k] != b'\n' {
                                k += 1;
                            }
                            i = k;
                            continue;
                        }
                    }
                }
            }
            let unconditional = matches!(
                key,
                b"nonce" | b"cnonce" | b"opaque" | b"response" | b"nextnonce" | b"rspauth"
            );
            let digest_param = digest_from
                && matches!(
                    key,
                    b"username"
                        | b"realm"
                        | b"nonce"
                        | b"uri"
                        | b"response"
                        | b"cnonce"
                        | b"opaque"
                        | b"qop"
                        | b"nc"
                        | b"algorithm"
                        | b"stale"
                        | b"domain"
                );
            if unconditional || digest_param {
                let mut j = i;
                // JSON-ish quoted key: `"nonce": "value"`.
                if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                    j += 1;
                }
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    let value_end = if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                        let quote = bytes[j];
                        let mut k = j + 1;
                        while k < bytes.len() {
                            if bytes[k] == b'\\' {
                                k += 2;
                                continue;
                            }
                            if bytes[k] == quote {
                                k += 1;
                                break;
                            }
                            k += 1;
                        }
                        k.min(bytes.len())
                    } else {
                        let mut k = j;
                        while k < bytes.len()
                            && bytes[k] > b' '
                            && !matches!(
                                bytes[k],
                                b',' | b';' | b'&' | b')' | b']' | b'}' | b'>' | b'"' | b'\''
                            )
                        {
                            k += 1;
                        }
                        k
                    };
                    if value_end > j {
                        out.push_str(&text[key_start..j]);
                        out.push_str(REDACTED_MARKER);
                        i = value_end;
                        continue;
                    }
                }
            }
            out.push_str(&text[key_start..i]);
            continue;
        }
        // Copy one char (byte index stays on a char boundary:
        // every multi-byte step above stops at ASCII bytes).
        let ch_len = text[i..].chars().next().map_or(1, |c| c.len_utf8());
        out.push_str(&text[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// A planted `[redacted]` marker is not proof of redaction:
/// `[redacted]hunter`, `[redacted]/hunter` and
/// `hunter[redacted]` carry live residue glued to the marker.
/// Legitimate marker placements are a value position
/// (`token=[redacted]`, `nonce="[redacted]"`, `-p[redacted]`),
/// userinfo (`://[redacted]@host`), a list item
/// (`token=[redacted],nonce=[redacted]`), or punctuation
/// closing around it (`([redacted])`). Anything alphanumeric
/// glued to the marker outside those shapes is residue.
///
/// Following material in the same token is judged by
/// delimiter category, not delimiter spelling: every
/// segment behind the marker must be a benign assignment
/// item, a marker item, or empty/punctuation, whatever
/// character joins it — ASCII or Unicode punctuation or
/// symbol, fullwidth twin, or percent-encoded delimiter.
/// A benign assignment filler (`&y=2`) therefore does not
/// launder a bare segment behind it
/// (`token=[redacted]&y=2|hunter`,
/// `token=[redacted]&y=2%26hunter`). Assignment values are
/// a single material segment (identifier joiners `-_.`
/// included), a marker, or a closed quoted string; a
/// delimiter inside an unquoted value starts a new segment
/// that must judge on its own, so ordinary path, pipe,
/// fragment, and similar values behind a marker collapse
/// fail-closed as a flagged benign conflict rather than
/// standing by a finite value-shape exception.
///
/// Each token is judged once: the first marker's suffix
/// scan covers every following item in the token, and
/// later markers in an already-judged suffix only need
/// their glued-prefix check, so a benign multi-marker
/// token stays linear instead of rescanning per marker.
fn marker_residue(text: &str) -> bool {
    for token in text.split_whitespace() {
        if !token.contains(REDACTED_MARKER) {
            continue;
        }
        // Byte offset up to which this token's following
        // items have already been judged clean by an
        // earlier marker's suffix scan.
        let mut judged_until = 0usize;
        for (idx, _) in token.match_indices(REDACTED_MARKER) {
            let prefix = &token[..idx];
            // Alphanumeric glued before the marker is
            // residue, except the `-p[redacted]`
            // attached-password form the shared redactor
            // itself emits.
            let attached_p = prefix.len() >= 2
                && prefix.len() <= 4
                && prefix.starts_with('-')
                && prefix[1..].chars().all(|c| c.is_ascii_alphabetic())
                && prefix.ends_with('p');
            if prefix
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric())
                && !attached_p
            {
                return true;
            }
            if idx < judged_until {
                continue;
            }
            let suffix = &token[idx + REDACTED_MARKER.len()..];
            if suffix_residue(suffix) {
                return true;
            }
            // A userinfo suffix (`[redacted]@host…`) stands
            // as a documented class without judging the
            // host tail, so it does not mark the token
            // judged: a later marker still judges its own
            // suffix. Every other clean suffix was judged
            // to the token end.
            if first_judged_char(suffix) != Some('@') {
                judged_until = token.len();
            }
        }
    }
    false
}

/// One judged atom of a marker suffix. Material segments
/// aggregate alphanumeric characters and the identifier
/// joiners `-_.`; every other character is a delimiter,
/// an assignment separator, a quote, or a bracket by
/// category, after percent-decoding and fullwidth folding.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SuffixAtom {
    Segment { has_alnum: bool },
    Marker,
    Separator,
    Quote(char),
    Open,
    Close,
    Delimiter,
}

/// The judged form of the first character of `suffix`:
/// percent triplets decode, fullwidth ASCII folds.
fn first_judged_char(suffix: &str) -> Option<char> {
    let mut chars = suffix.chars();
    let c = chars.next()?;
    if c == '%' {
        let hex: String = chars.by_ref().take(2).collect();
        if hex.len() == 2 {
            if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                return Some(if byte.is_ascii() { byte as char } else { 'x' });
            }
        }
        return Some('%');
    }
    Some(fold_fullwidth(c))
}

fn fold_fullwidth(c: char) -> char {
    // Fullwidth ASCII variants U+FF01..=U+FF5E fold to
    // their ASCII twins by range, like the shared
    // redactor's compatibility fold.
    if ('\u{ff01}'..='\u{ff5e}').contains(&c) {
        char::from_u32(c as u32 - 0xff01 + 0x21).unwrap_or(c)
    } else {
        c
    }
}

fn suffix_atoms(suffix: &str) -> Vec<SuffixAtom> {
    let mut atoms: Vec<SuffixAtom> = Vec::new();
    let bytes = suffix.as_bytes();
    let mut i = 0usize;
    while i < suffix.len() {
        if suffix[i..].starts_with(REDACTED_MARKER) {
            atoms.push(SuffixAtom::Marker);
            i += REDACTED_MARKER.len();
            continue;
        }
        let c = suffix[i..].chars().next().unwrap_or('\0');
        // Percent triplets judge by their decoded
        // category: `%26` is a delimiter, `%3D` an
        // assignment separator, `%68` material. A
        // double-encoded delimiter (`%2526`) decodes
        // once to a `%` delimiter and leaves the rest
        // as a bare segment, so it fails closed too.
        let (judged, width) = if c == '%'
            && i + 2 < suffix.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let byte = u8::from_str_radix(&suffix[i + 1..i + 3], 16).unwrap_or(b'%');
            (if byte.is_ascii() { byte as char } else { 'x' }, 3)
        } else {
            (fold_fullwidth(c), c.len_utf8())
        };
        i += width;
        let atom = if judged.is_alphanumeric() || matches!(judged, '-' | '_' | '.') {
            SuffixAtom::Segment {
                has_alnum: judged.is_alphanumeric(),
            }
        } else if matches!(judged, '=' | ':') {
            SuffixAtom::Separator
        } else if matches!(judged, '"' | '\'') {
            SuffixAtom::Quote(judged)
        } else if matches!(judged, '[' | '{' | '(' | '<') {
            SuffixAtom::Open
        } else if matches!(judged, ']' | '}' | ')' | '>') {
            SuffixAtom::Close
        } else {
            SuffixAtom::Delimiter
        };
        // Aggregate material runs and delimiter runs so
        // the atom count stays proportional to segments.
        match (atoms.last_mut(), atom) {
            (
                Some(SuffixAtom::Segment { has_alnum }),
                SuffixAtom::Segment {
                    has_alnum: next_alnum,
                },
            ) => {
                *has_alnum |= next_alnum;
            }
            (Some(SuffixAtom::Delimiter), SuffixAtom::Delimiter) => {}
            _ => atoms.push(atom),
        }
    }
    atoms
}

fn suffix_residue(suffix: &str) -> bool {
    if suffix.is_empty() || first_judged_char(suffix) == Some('@') {
        return false;
    }
    atoms_residue(&suffix_atoms(suffix), false, 0)
}

/// Judge a sequence of suffix atoms: every item must be a
/// benign assignment, a marker, a quoted assignment, or
/// empty/punctuation, separated from the previous item by
/// some delimiter category. A bare material segment
/// anywhere is residue. `separated` is whether a
/// delimiter precedes the first item (false directly
/// behind the marker, where a glued item is residue;
/// true inside quotes, where the quote separates).
fn atoms_residue(atoms: &[SuffixAtom], mut separated: bool, depth: usize) -> bool {
    let mut item_seen = false;
    let mut i = 0usize;
    while i < atoms.len() {
        match atoms[i] {
            SuffixAtom::Delimiter
            | SuffixAtom::Close
            | SuffixAtom::Separator
            | SuffixAtom::Open => {
                separated = true;
                i += 1;
            }
            SuffixAtom::Marker => {
                if !separated {
                    return true;
                }
                item_seen = true;
                separated = false;
                i += 1;
            }
            SuffixAtom::Quote(quote) => {
                // A quoted item judges by its content: a
                // quoted assignment stands, a quoted bare
                // segment is residue. Glued to the
                // previous item without a separator, any
                // alphanumeric content is residue. Quote
                // nesting is depth-bounded fail-closed.
                let closing = atoms[i + 1..]
                    .iter()
                    .position(|a| *a == SuffixAtom::Quote(quote))
                    .map(|p| i + 1 + p);
                let (content, next) = match closing {
                    Some(j) => (&atoms[i + 1..j], j + 1),
                    None => (&atoms[i + 1..], atoms.len()),
                };
                let has_alnum = content.iter().any(|a| {
                    matches!(
                        a,
                        SuffixAtom::Segment { has_alnum: true } | SuffixAtom::Marker
                    )
                });
                if depth >= 8 {
                    if has_alnum {
                        return true;
                    }
                } else if atoms_residue(content, true, depth + 1) {
                    return true;
                }
                if has_alnum && item_seen && !separated {
                    return true;
                }
                if has_alnum {
                    item_seen = true;
                    separated = false;
                } else {
                    separated = true;
                }
                i = next;
            }
            SuffixAtom::Segment { has_alnum } => {
                if !has_alnum {
                    // Joiner-only material is punctuation.
                    separated = true;
                    i += 1;
                    continue;
                }
                if atoms.get(i + 1) != Some(&SuffixAtom::Separator) {
                    // Bare segment item, whatever delimiter
                    // spelling joined it.
                    return true;
                }
                if !separated {
                    // Assignment glued to the marker or to
                    // the previous item.
                    return true;
                }
                // Assignment item: key segment, separator,
                // then a single-segment, marker, or closed
                // quoted value. An empty value leaves the
                // next atom to judge as a separator or
                // item of its own.
                i += 2;
                match atoms.get(i) {
                    Some(SuffixAtom::Segment { .. }) | Some(SuffixAtom::Marker) => {
                        i += 1;
                    }
                    Some(SuffixAtom::Quote(quote)) => {
                        let quote = *quote;
                        match atoms[i + 1..]
                            .iter()
                            .position(|a| *a == SuffixAtom::Quote(quote))
                        {
                            // Closed quoted value stands
                            // whole, delimiters inside it
                            // included.
                            Some(p) => i += p + 2,
                            None => {
                                // Unclosed quoted value: a
                                // single segment stands, a
                                // delimiter with material
                                // behind it is a bare tail.
                                let content = &atoms[i + 1..];
                                let mut seen_separator = false;
                                for atom in content {
                                    match atom {
                                        SuffixAtom::Segment { has_alnum: true }
                                        | SuffixAtom::Marker => {
                                            if seen_separator {
                                                return true;
                                            }
                                        }
                                        SuffixAtom::Segment { .. } => {}
                                        _ => seen_separator = true,
                                    }
                                }
                                i = atoms.len();
                            }
                        }
                    }
                    _ => {}
                }
                item_seen = true;
                separated = false;
            }
        }
    }
    false
}

fn placeholder_for(text: &str) -> String {
    let mut p = "zxqplaceholderqxz".to_string();
    while text.contains(&p) {
        p.push('x');
    }
    p
}

/// Output cap for an uncapped scan of `text`: the shared
/// redactor's cap is an output cap, and replacing a short
/// value with `[redacted]` expands the text, so a cap of
/// exactly the input length truncates the marker itself
/// (`sync token=hunter2` at cap 18 came back
/// `sync token=[redact`, which no marker check recognises).
/// Six times the byte length bounds every token's expansion
/// (`-p1` -> `-p[redacted]` is the worst ratio) with room.
fn scan_cap_for(text: &str) -> usize {
    text.len().saturating_mul(6).saturating_add(64)
}

/// Sentinel view: format/control runs collapse to one ZWSP
/// instead of joining, preserving the "format char was the
/// separator" signal (`password<ZWSP>hunter2` is key + value,
/// which the shared redactor redacts whole; strip-joining it
/// to `passwordhunter2` would launder it into a benign
/// token). Whitespace controls stay separators. Collects
/// until `cap` cleaned chars, like [`sanitize_wide`].
fn sanitize_wide_sentinel(text: &str, cap: usize) -> String {
    let mut out = String::new();
    let mut cleaned = 0usize;
    let mut in_format_run = false;
    for c in text.chars() {
        if cleaned >= cap {
            break;
        }
        if matches!(c, '\t' | '\n' | '\r') {
            out.push(' ');
            cleaned += 1;
            in_format_run = false;
        } else if c.is_control() || is_format_char(c) {
            if !in_format_run {
                out.push('\u{200b}');
                in_format_run = true;
            }
        } else {
            out.push(c);
            cleaned += 1;
            in_format_run = false;
        }
    }
    out
}

/// Did a scan of `scrubbed` (markers replaced by `placeholder`)
/// consume anything beyond the placeholder itself? Token-pair
/// comparison: a token that comes back as itself, or with
/// exactly its placeholder swapped for the marker, or as a
/// whole-token marker whose residue is only a key/separator
/// (`session=<placeholder>;` under Cookie mode), consumed
/// nothing live. Any other marker introduction consumed real
/// credential material.
fn scan_consumed_secret(scrubbed: &str, probed: &str, placeholder: &str) -> bool {
    let before: Vec<&str> = scrubbed.split_whitespace().collect();
    let after: Vec<&str> = probed.split_whitespace().collect();
    if before.len() != after.len() {
        // Token count moved (quoted spaced value collapsed,
        // supplement ate a tail): a marker in the output of a
        // scan whose input held no live shape we can account
        // for token-by-token is treated as consumption.
        return probed.contains(REDACTED_MARKER)
            && probed != scrubbed.replace(placeholder, REDACTED_MARKER);
    }
    before.iter().zip(&after).any(|(s, p)| {
        if s == p || !p.contains(REDACTED_MARKER) {
            return false;
        }
        if !s.contains(placeholder) {
            return true;
        }
        if *p == s.replace(placeholder, REDACTED_MARKER) {
            return false;
        }
        if *p == REDACTED_MARKER {
            let residue = s.replace(placeholder, "");
            let value_part = match residue.rfind(['=', ':']) {
                Some(pos) => &residue[pos + 1..],
                None => residue.as_str(),
            };
            return value_part.chars().any(|c| c.is_alphanumeric())
                && !(residue.len() <= 4
                    && residue.starts_with('-')
                    && residue[1..].chars().all(|c| c.is_ascii_alphabetic()));
        }
        true
    })
}

/// Scan one scrubbed fragment (whole text, shield window, or
/// single hint token) through supplement + shared redactor,
/// uncapped, and report whether live material was consumed.
fn fragment_consumes_secret(scrubbed: &str, placeholder: &str) -> bool {
    let supplemented = redact_auth_supplement(scrubbed);
    let probed = guarded_shared_stage(&supplemented, scan_cap_for(&supplemented));
    // The supplement stage can itself consume the secret
    // (nonce=…, userinfo, JWT) before the shared redactor
    // runs; judge the combined output against the input.
    scan_consumed_secret(scrubbed, &probed, placeholder)
}

/// Is the token after a marker a bare word that could be the
/// live value the planted marker is shielding? Assignment
/// items, options, paths and further markers are separate
/// structure; a bare alphanumeric word is not. Returns the
/// following token index and whether it sits behind a lone
/// separator (`Cookie: [redacted] = hunter`), which is a
/// value position even when the marker itself was produced
/// by a real redaction.
fn following_bare_token(tokens: &[&str], marker_idx: usize) -> Option<(usize, bool)> {
    let mut next = marker_idx + 1;
    let mut behind_separator = false;
    while let Some(tok) = tokens.get(next) {
        if tok
            .chars()
            .all(|c| matches!(c, '=' | ':' | ',' | ';' | '.' | ')' | ']' | '}' | '/'))
        {
            behind_separator = true;
            next += 1;
            continue;
        }
        break;
    }
    let tok = tokens.get(next)?;
    if tok.contains(REDACTED_MARKER) {
        return None;
    }
    let trimmed = tok.trim_start_matches(['"', '\'', '(', '[', '{']);
    if trimmed.starts_with('-')
        && trimmed[1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '-')
    {
        return None; // next option, not a value continuation
    }
    // No assignment/path exemption: `ZQXW:tail`, `ZQXW=tail`
    // and `ZQXW/tail` after a planted marker are the shielded
    // value wearing structure. Provenance in verify_candidate
    // already protects benign tails after a *real* redaction,
    // so only planted-marker cases are repaired.
    let glued_separator = trimmed.starts_with(['=', ':']);
    trimmed
        .trim_start_matches(['=', ':', '/'])
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric())
        .then_some((next, behind_separator || glued_separator))
}

/// Credential-context hits for markers: scrub every marker
/// to a placeholder and probe the context — never skip a
/// window for containing a marker. A marker sitting in a
/// credential-value position (the placeholder is consumed as
/// the value, or the surrounding key/scheme says so) with a
/// bare word after it may be shielding that word:
/// `--password [redacted] hunter`, `Bearer [redacted] hunter`
/// and `token=[redacted] hunter` are indistinguishable, in
/// the candidate alone, from a legitimately redacted value
/// followed by a benign word — provenance (was the marker
/// planted in the original, or produced by redacting a real
/// value?) decides, in [`verify_candidate`]. A marker
/// terminated inside its token (`://[redacted]@host retry`)
/// or followed by structure (assignment, option, end) is
/// not a hit. Returns (marker token, following token,
/// behind-separator) triples.
fn marker_context_hits(
    text: &str,
    scrubbed: &str,
    probed: &str,
    placeholder: &str,
) -> Vec<(usize, usize, bool)> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let scrubbed_tokens: Vec<&str> = scrubbed.split_whitespace().collect();
    let probed_tokens: Vec<&str> = probed.split_whitespace().collect();
    let aligned = tokens.len() == scrubbed_tokens.len() && tokens.len() == probed_tokens.len();
    const CONTEXT_WORDS: &[&str] = &[
        "--password",
        "password",
        "passwd",
        "passphrase",
        "--token",
        "token",
        "bearer",
        "basic",
        "digest",
        "authorization",
        "authorization:",
        "proxy-authorization",
        "proxy-authorization:",
        "www-authenticate",
        "www-authenticate:",
        "proxy-authenticate",
        "proxy-authenticate:",
        "authentication-info",
        "authentication-info:",
        "cookie",
        "cookie:",
        "set-cookie",
        "set-cookie:",
        "session",
        "secret",
        "api-key",
        "x-api-key",
        "nonce",
        "opaque",
        "sid",
        "csrf",
        "xsrf",
        "code",
        "pass",
        "pwd",
        "pin",
        "otp",
        "totp",
        "phpsessid",
        "jsessionid",
        "backupcode",
        "--sid",
        "--csrf",
        "--xsrf",
        "--code",
        "--pass",
        "--pwd",
        "--pin",
        "--otp",
        "--totp",
        "--phpsessid",
        "--jsessionid",
        "--backupcode",
        "pw",
        "jwt",
        "sig",
        "mfa",
        "cert",
        "api",
        "user",
        "auth",
        "key",
        "refresh",
        "private",
        "cookie",
        "nonce",
        "--api",
        "--user-key",
        "--auth",
        "--key",
        "--refresh",
        "--private",
        "--cookie",
        "--nonce",
        "--pw",
        "--jwt",
        "--sig",
        "--mfa",
        "--cert",
        "-p",
        "-u",
        "--user",
        "--proxy-user",
        "--username",
    ];
    let mut hits = Vec::new();
    for (idx, tok) in tokens.iter().enumerate() {
        let Some(marker_at) = tok.rfind(REDACTED_MARKER) else {
            continue;
        };
        let suffix = &tok[marker_at + REDACTED_MARKER.len()..];
        // Terminated inside the token: userinfo host or a
        // following list assignment closes the value.
        if suffix.starts_with('@')
            || (suffix.starts_with([',', ';'])
                && suffix[1..].contains(['=', ':'])
                && !suffix[1..].starts_with(REDACTED_MARKER))
        {
            continue;
        }
        if suffix.chars().any(|c| c.is_alphanumeric()) {
            continue; // residue check already judged this
        }
        let Some((following, behind_separator)) = following_bare_token(&tokens, idx) else {
            continue;
        };
        let prefix = &tok[..marker_at];
        let prefix_lower = prefix.to_ascii_lowercase();
        let assignment_value = (prefix.contains(['=', ':'])
            || ((prefix.contains(['/', '\\'])
                || ["%3a", "%2f", "%5c", "%252f", "%253a", "%255c"]
                    .iter()
                    .any(|sep| prefix_lower.contains(sep)))
                && crate::unitfiles::slash_secret_key(prefix)))
            && prefix.chars().any(|c| c.is_ascii_alphabetic());
        let attached_p = prefix.len() >= 2
            && prefix.len() <= 4
            && prefix.starts_with('-')
            && prefix.ends_with('p');
        let prev_context = [idx.checked_sub(1), idx.checked_sub(2)]
            .into_iter()
            .flatten()
            .any(|p| {
                let prev = tokens[p]
                    .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | ';'))
                    .to_ascii_lowercase();
                CONTEXT_WORDS.contains(&prev.as_str())
                    || crate::unitfiles::glued_secret_key(&prev)
                    || crate::unitfiles::slash_secret_key(&prev)
                    || prev.ends_with('=')
                    || prev.ends_with(':')
            });
        let placeholder_consumed = aligned
            && scrubbed_tokens[idx].contains(placeholder)
            && !probed_tokens[idx].contains(placeholder)
            && probed_tokens[idx].contains(REDACTED_MARKER);
        if assignment_value || attached_p || prev_context || placeholder_consumed {
            hits.push((idx, following, behind_separator));
        }
    }
    hits
}

fn context_hits_for(text: &str) -> Vec<(usize, usize, bool)> {
    let placeholder = placeholder_for(text);
    let scrubbed = text.replace(REDACTED_MARKER, &placeholder);
    let supplemented = redact_auth_supplement(&scrubbed);
    let probed = guarded_shared_stage(&supplemented, scan_cap_for(&supplemented));
    marker_context_hits(text, &scrubbed, &probed, &placeholder)
}

/// Why a text probes dirty, kept apart because the repair
/// and the provenance judgement differ per reason.
#[derive(Clone, Copy, Default)]
struct ProbeReasons {
    residue: bool,
    consumed: bool,
    context: bool,
    context_separator: bool,
    shield: bool,
    hint: bool,
}

impl ProbeReasons {
    fn any(&self) -> bool {
        self.residue
            || self.consumed
            || self.context
            || self.context_separator
            || self.shield
            || self.hint
    }
    fn context_only(&self) -> bool {
        self.context
            && !self.residue
            && !self.consumed
            && !self.context_separator
            && !self.shield
            && !self.hint
    }
}

/// Does `text` carry a credential shape, live or shielded,
/// and why? Judged on both the strip-joined cleaned view
/// and the sentinel view (format char as separator), uncapped:
/// the whole text through supplement + shared redactor,
/// marker residue/context checks with markers scrubbed to a
/// placeholder (no window is ever skipped for containing
/// one), targeted windows behind pass-through shields
/// (`-u`/`--user` next-arg, Cookie mode's one-token reach:
/// `Cookie: session = hunter` and `-u password=hunter` ride
/// through the whole-text scan), and standalone probing of
/// credential-hint tokens a shield may have covered.
fn probe_reasons(text: &str) -> ProbeReasons {
    let cleaned = sanitize_wide(text, usize::MAX);
    let mut reasons = ProbeReasons {
        // Marker-following material judges by the same
        // shared judgement in every sink: a planted
        // marker shielding an ordinary-key credential
        // assignment or a userinfo tail is residue in
        // retained and probe exactly as in capped
        // display, while benign marker neighbours the
        // shared judgement leaves exact stand.
        residue: marker_residue(&cleaned)
            || cleaned.split_whitespace().any(|token| {
                token.contains(REDACTED_MARKER) && shared_supplement_token(token) != token
            }),
        ..ProbeReasons::default()
    };
    let placeholder = placeholder_for(&cleaned);
    let scrubbed = cleaned.replace(REDACTED_MARKER, &placeholder);
    let supplemented = redact_auth_supplement(&scrubbed);
    let probed = guarded_shared_stage(&supplemented, scan_cap_for(&supplemented));
    reasons.consumed = scan_consumed_secret(&scrubbed, &probed, &placeholder);
    let hits = marker_context_hits(&cleaned, &scrubbed, &probed, &placeholder);
    reasons.context = !hits.is_empty();
    reasons.context_separator = hits.iter().any(|h| h.2);
    // Sentinel view: a format/control separator between key
    // and value must judge as key + value, not join away.
    let sentinel = sanitize_wide_sentinel(text, usize::MAX);
    if sentinel != cleaned {
        reasons.residue |= marker_residue(&sentinel);
        let s_placeholder = placeholder_for(&sentinel);
        let s_scrubbed = sentinel.replace(REDACTED_MARKER, &s_placeholder);
        reasons.consumed |= fragment_consumes_secret(&s_scrubbed, &s_placeholder);
    }
    let tokens: Vec<&str> = scrubbed.split_whitespace().collect();
    // Pass-through shields: probe the shielded argument(s)
    // standalone, where the shield cannot cover them.
    for (idx, tok) in tokens.iter().enumerate() {
        let norm = tok
            .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | ';'))
            .to_ascii_lowercase();
        let shield = matches!(
            norm.as_str(),
            "-u" | "--user"
                | "--proxy-user"
                | "--username"
                | "cookie:"
                | "set-cookie:"
                | "cookie="
                | "set-cookie="
        );
        if !shield {
            continue;
        }
        for width in 1..=6usize {
            let Some(window) = tokens.get(idx + 1..idx + 1 + width) else {
                break;
            };
            if fragment_consumes_secret(&window.join(" "), &placeholder) {
                reasons.shield = true;
            }
        }
    }
    // Credential-hint tokens standalone: a nested assignment
    // or userinfo token the whole scan passed through under
    // some other context still judges itself.
    const HINTS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "token",
        "secret",
        "cookie",
        "session",
        "authorization",
        "bearer",
        "basic",
        "digest",
        "nonce",
        "opaque",
        "cnonce",
        "response",
        "credential",
        "private",
        "apikey",
        "api-key",
        "api_key",
        "jwt",
        "sid",
        "csrf",
        "xsrf",
        "code",
        "pass",
        "phpsessid",
        "backupcode",
        "pw",
        "sig",
        "mfa",
        "cert",
        "api",
        "user",
        "auth",
        "key",
        "refresh",
        "private",
        "cookie",
        "nonce",
        "totp",
        "eyj",
        "ghp_",
        "github_pat_",
        "sk-",
        "akia",
    ];
    for tok in &tokens {
        let lower = tok.to_ascii_lowercase();
        let hint = HINTS.iter().any(|h| lower.contains(h))
            || crate::unitfiles::glued_secret_key(tok)
            || (tok.contains('@') && tok.contains(':'))
            || (tok.contains('=') && lower.contains("key"));
        if hint && fragment_consumes_secret(tok, &placeholder) {
            reasons.hint = true;
        }
    }
    reasons
}

fn credential_probe(text: &str) -> bool {
    probe_reasons(text).any()
}

/// Supplement + shared-redactor candidate for `text`, from
/// whichever view (strip-joined or sentinel) actually
/// redacts: the cleaned view catches a key split by format
/// chars (`nonce<ZWSP>=…`), the sentinel view catches a
/// value separated by one (`password<ZWSP>hunter2`).
fn redaction_candidate(text: &str) -> String {
    let cleaned = sanitize_wide(text, usize::MAX);
    let supplemented = redact_auth_supplement(&cleaned);
    let candidate_clean = guarded_shared_stage(&supplemented, scan_cap_for(&supplemented));
    if candidate_clean.contains(REDACTED_MARKER) {
        return candidate_clean;
    }
    let sentinel = sanitize_wide_sentinel(text, usize::MAX);
    if sentinel != cleaned {
        let supplemented = redact_auth_supplement(&sentinel);
        let candidate_raw = guarded_shared_stage(&supplemented, scan_cap_for(&supplemented));
        if candidate_raw.contains(REDACTED_MARKER) {
            return candidate_raw;
        }
    }
    candidate_clean
}

/// One targeted repair of a dirty candidate: residue token
/// to a marker, shielded window / hint token to its own
/// redacted form, or the bare word behind a marker context
/// to a marker. `None` when no targeted repair applies.
fn repair_once(current: &str, reasons: &ProbeReasons) -> Option<String> {
    let tokens: Vec<String> = current.split_whitespace().map(str::to_string).collect();
    if reasons.residue {
        let repaired: Vec<String> = tokens
            .iter()
            .map(|t| {
                if t.contains(REDACTED_MARKER) && marker_residue(t) {
                    REDACTED_MARKER.to_string()
                } else {
                    t.clone()
                }
            })
            .collect();
        if repaired != tokens {
            return Some(repaired.join(" "));
        }
    }
    let placeholder = placeholder_for(current);
    if reasons.shield {
        for (idx, tok) in tokens.iter().enumerate() {
            let norm = tok
                .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | ';'))
                .to_ascii_lowercase();
            if !matches!(
                norm.as_str(),
                "-u" | "--user"
                    | "--proxy-user"
                    | "--username"
                    | "cookie:"
                    | "set-cookie:"
                    | "cookie="
                    | "set-cookie="
            ) {
                continue;
            }
            for width in 1..=6usize {
                let Some(window) = tokens.get(idx + 1..idx + 1 + width) else {
                    break;
                };
                let joined = window.join(" ");
                let scrubbed = joined.replace(REDACTED_MARKER, &placeholder);
                if fragment_consumes_secret(&scrubbed, &placeholder) {
                    let replacement = redaction_candidate(&joined);
                    let replacement = if credential_probe(&replacement) {
                        REDACTED_MARKER.to_string()
                    } else {
                        replacement
                    };
                    let mut repaired: Vec<String> = tokens[..=idx].to_vec();
                    repaired.push(replacement);
                    repaired.extend_from_slice(&tokens[idx + 1 + width..]);
                    return Some(repaired.join(" "));
                }
            }
        }
    }
    if reasons.hint {
        for (idx, tok) in tokens.iter().enumerate() {
            let scrubbed = tok.replace(REDACTED_MARKER, &placeholder);
            if fragment_consumes_secret(&scrubbed, &placeholder) {
                let replacement = redaction_candidate(tok);
                let replacement = if credential_probe(&replacement) {
                    REDACTED_MARKER.to_string()
                } else {
                    replacement
                };
                let mut repaired = tokens.clone();
                repaired[idx] = replacement;
                return Some(repaired.join(" "));
            }
        }
    }
    if reasons.context || reasons.context_separator {
        if let Some(&(_, following, _)) = context_hits_for(current).first() {
            let mut repaired = tokens.clone();
            if following < repaired.len() {
                repaired[following] = REDACTED_MARKER.to_string();
                return Some(repaired.join(" "));
            }
        }
    }
    None
}

/// Verify a redaction candidate against its provenance. A
/// candidate dirty only for marker-context (a bare word
/// after a redacted value) is accepted when the original
/// had no planted marker context: the marker was produced
/// by redacting a real value and the word is benign tail
/// (`password=hunter2 tail`). When the original marker was
/// planted (`token=[redacted] hunter2`), or the word sits
/// behind a separator (`Cookie: [redacted] = hunter2`), the
/// word is repaired to a marker. Shielded/hint/residue
/// dirt is repaired token-targeted; anything unrepairable
/// collapses to the whole-field marker rather than leak.
fn verify_candidate_planted(
    candidate: &str,
    _original: &ProbeReasons,
    planted: bool,
    original_planted_cred: bool,
) -> String {
    let mut current = candidate.to_string();
    if planted {
        // Planted marker shielding a following token: repair
        // it, in one O(tokens) pass. This is the closure of
        // the old repair-and-recurse loop (which rescanned
        // and walked back over marker runs, O(tokens^2)):
        // a marker in credential position repairs the next
        // bare token; when the credential source is the
        // preceding non-marker token (`foo= [redacted] a b`,
        // `sid [redacted] a b`) the repaired token is itself
        // a marker in that same context, so the chain
        // continues, while a marker whose only credential
        // signal is its own separator (`token=[redacted] a`)
        // repairs exactly one token. A non-alphanumeric
        // token or a fresh non-marker token resets the
        // context, exactly as the recursive form judged it.
        // Bare short keys (`sid`, `csrf`, `code`, `pass`,
        // `phpsessid`, `backupcode`, ...) are credential
        // position too, matched by segment so `--sid` and
        // `connect.sid` count but a substring does not.
        let cred_prev = |t: &str| {
            // Long credential words keep the old substring
            // judgement; short keys match by segment below.
            let lower = t.to_ascii_lowercase();
            crate::unitfiles::glued_secret_key(t)
                || crate::unitfiles::slash_secret_key(t)
                || t.contains(['=', ':'])
                || [
                    "bearer",
                    "basic",
                    "digest",
                    "token",
                    "password",
                    "secret",
                    "authorization",
                    "cookie",
                    "session",
                    "credential",
                    "passphrase",
                    "phpsessid",
                    "backupcode",
                ]
                .iter()
                .any(|w| lower.contains(w))
                || lower
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|seg| {
                        matches!(
                            seg,
                            "bearer"
                                | "basic"
                                | "digest"
                                | "token"
                                | "password"
                                | "passwd"
                                | "passphrase"
                                | "secret"
                                | "authorization"
                                | "cookie"
                                | "session"
                                | "credential"
                                | "auth"
                                | "api"
                                | "key"
                                | "nonce"
                                | "opaque"
                                | "sid"
                                | "csrf"
                                | "xsrf"
                                | "code"
                                | "pass"
                                | "pwd"
                                | "pin"
                                | "otp"
                                | "totp"
                                | "phpsessid"
                                | "jsessionid"
                                | "backupcode"
                                | "jwt"
                                | "pw"
                                | "sig"
                                | "mfa"
                                | "cert"
                                | "private"
                                | "user"
                                | "refresh"
                        )
                    })
        };
        let toks: Vec<&str> = candidate.split_whitespace().collect();
        let mut repaired: Vec<String> = toks.iter().map(|s| s.to_string()).collect();
        let mut changed = false;
        let mut last_non_marker: Option<&str> = None;
        // Whether the next bare token is shielded, and
        // whether repairing it keeps the chain alive.
        let mut trigger: Option<bool> = None;
        let mut first_marker = true;
        for (idx, tok) in toks.iter().enumerate() {
            if tok.contains(REDACTED_MARKER) {
                let prev_cred = last_non_marker.is_some_and(cred_prev);
                // Slash / percent separator before the marker
                // (`mysid/[redacted] hunter2`,
                // `mysid%3A[redacted] hunter2`) is credential
                // position too; a benign path prefix
                // (`theme/[redacted] news`) is not.
                let prefix = tok.split(REDACTED_MARKER).next().unwrap_or("");
                let prefix_lower = prefix.to_ascii_lowercase();
                let slash_cred = (prefix.contains(['/', '\\'])
                    || ["%3a", "%2f", "%5c", "%252f", "%253a", "%255c"]
                        .iter()
                        .any(|sep| prefix_lower.contains(sep)))
                    && crate::unitfiles::slash_secret_key(prefix);
                trigger = if prev_cred || tok.contains(['=', ':']) || slash_cred {
                    Some(prev_cred)
                } else if first_marker && original_planted_cred {
                    // Candidate collapsed to a bare marker
                    // (`sid%3A[redacted] hunter2` -> `[redacted]
                    // hunter2`), losing the credential prefix:
                    // provenance from the original still
                    // repairs the follower.
                    Some(false)
                } else {
                    None
                };
                first_marker = false;
                continue;
            }
            if let Some(continuing) = trigger.take() {
                if tok.chars().any(|c| c.is_alphanumeric()) {
                    repaired[idx] = REDACTED_MARKER.to_string();
                    changed = true;
                    if continuing {
                        trigger = Some(true);
                    }
                    continue;
                }
            }
            last_non_marker = Some(tok);
        }
        if changed {
            current = repaired.join(" ");
        }
    }
    if !planted {
        let r = probe_reasons(candidate);
        // Consumed waiver only when the original itself
        // consumed live material (marker is ours), never
        // for planted input (planted branch above).
        if !r.residue
            && (!r.consumed || _original.consumed)
            && !r.shield
            && !r.hint
            && !r.context_separator
        {
            return candidate.to_string();
        }
    }
    for _ in 0..8 {
        let reasons = probe_reasons(&current);
        if !reasons.any() {
            return current;
        }
        if reasons.context_only() && !planted {
            return current;
        }
        match repair_once(&current, &reasons) {
            Some(repaired) if repaired != current => current = repaired,
            _ => break,
        }
    }
    let reasons = probe_reasons(&current);
    if !reasons.any() || (reasons.context_only() && !planted) {
        current
    } else {
        REDACTED_MARKER.into()
    }
}

/// Was a marker in the original planted in credential
/// position (exact/glued key on an assignment, slash,
/// backslash or percent separator, or a credential word
/// before it)? Provenance for candidates that collapse to
/// a bare marker and lose the prefix.
fn planted_marker_cred_context(text: &str) -> bool {
    let toks: Vec<&str> = text.split_whitespace().collect();
    toks.iter().enumerate().any(|(idx, tok)| {
        if !tok.contains(REDACTED_MARKER) {
            return false;
        }
        let prefix = tok.split(REDACTED_MARKER).next().unwrap_or("");
        let lower = prefix.to_ascii_lowercase();
        let prefix_cred = (prefix.contains(['=', ':', '/', '\\'])
            || ["%3a", "%2f", "%5c", "%252f", "%253a", "%255c"]
                .iter()
                .any(|sep| lower.contains(sep)))
            && crate::unitfiles::slash_secret_key(prefix);
        let prev_cred = idx > 0 && {
            let prev = toks[idx - 1]
                .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}' | ',' | ';'))
                .to_ascii_lowercase();
            crate::unitfiles::slash_secret_key(&prev)
                || prev.ends_with(['=', ':'])
                || [
                    "bearer",
                    "basic",
                    "digest",
                    "token",
                    "password",
                    "secret",
                    "authorization",
                    "cookie",
                    "session",
                    "api",
                    "user",
                    "auth",
                    "key",
                    "refresh",
                    "private",
                    "nonce",
                    "sid",
                    "csrf",
                    "code",
                    "pass",
                    "backupcode",
                    "phpsessid",
                ]
                .contains(&prev.as_str())
        };
        prefix_cred || prev_cred
    })
}

/// Redact a field already cleaned and capped to exactly what
/// will be retained/displayed, guaranteeing the retained
/// region was actually scanned. Detection is uncapped (no
/// short-field shortcut — a multi-byte prefix or a long
/// single token must not push the credential past the scan,
/// and a six-token spaced assignment is judged whole). A
/// field with no credential shape returns verbatim;
/// otherwise the candidate is verified with provenance and
/// repaired token-targeted where a shield, planted marker
/// or spaced Cookie assignment left live material behind.
/// Input is bounded fail-closed: retained callers cap at
/// 4096 chars, so a field past a generous 16384-char bound
/// collapses to the marker rather than probing unbounded
/// hand-built input.
pub(crate) fn redact_retained(retained: &str) -> String {
    if retained.is_empty() {
        return String::new();
    }
    if retained.char_indices().nth(16384).is_some() {
        return REDACTED_MARKER.into();
    }
    let original = probe_reasons(retained);
    if !original.any() {
        return retained.to_string();
    }
    verify_candidate_planted(
        &redaction_candidate(retained),
        &original,
        retained.contains(REDACTED_MARKER),
        planted_marker_cred_context(retained),
    )
}

/// Unified display redaction pipeline, the one path every
/// display/export/Debug sink should take: sanitize-wide
/// strip-join (format/control padding cannot push a
/// credential out of the window, a control splitting a key
/// cannot shield it) over a scan window extending
/// [`REDACT_SCAN_EXTRA`] chars past `cap`, supplement, shared
/// redactor over the whole scan window (`cap + 8192`, not its
/// 512-char default), cap the redacted result to `cap` chars,
/// then verify the retained region with provenance so
/// pass-through contexts and planted markers cannot leak
/// into the capped field, while a benign tail after a real
/// redaction survives. The sentinel view runs alongside so a
/// format char used as the key/value separator still judges
/// as key + value. `exec` selects the argv form
/// (whitespace-normalising even when benign); otherwise
/// benign free text keeps its spacing.
pub(crate) fn redact_display_capped(text: &str, cap: usize, exec: bool) -> String {
    if cap == 0 {
        return String::new();
    }
    let scan_cap = cap.saturating_add(REDACT_SCAN_EXTRA);
    let window = sanitize_wide(text, scan_cap);
    let supplemented = redact_auth_supplement(&window);
    let redacted = guarded_shared_stage(&supplemented, scan_cap);
    let chosen = if redacted.contains(REDACTED_MARKER) {
        redacted
    } else {
        // Sentinel view: `password<ZWSP>hunter2` strip-joins
        // to a benign token in the cleaned view; judged with
        // the separator preserved it is key + value.
        let sentinel = sanitize_wide_sentinel(text, scan_cap);
        let raw_redacted = if sentinel != window {
            let supplemented = redact_auth_supplement(&sentinel);
            guarded_shared_stage(&supplemented, scan_cap)
        } else {
            String::new()
        };
        if raw_redacted.contains(REDACTED_MARKER) {
            raw_redacted
        } else if exec {
            redacted
        } else {
            window.clone()
        }
    };
    let capped: String = chosen.chars().take(cap).collect();
    // Provenance from the scan window: was a marker context
    // planted in the original, or produced by redaction?
    let original = probe_reasons(&window);
    let verified = verify_candidate_planted(
        &capped,
        &original,
        window.contains(REDACTED_MARKER),
        planted_marker_cred_context(&window),
    );
    verified.chars().take(cap).collect()
}

/// Free-text display redaction capped to `cap` chars; see
/// [`redact_display_capped`].
pub fn redact_display_text(text: &str, cap: usize) -> String {
    redact_display_capped(text, cap, false)
}

pub fn serialize_prefs(p: &Prefs) -> String {
    let theme = match p.theme {
        Some(ThemeChoice::Light) => "light",
        Some(ThemeChoice::Dark) => "dark",
        Some(ThemeChoice::Glass) => "glass",
        None => "",
    };
    format!(
        "# crabby-services preferences\ntheme={theme}\nfilter={}\nlocale={}\nquery={}\nselected={}\n",
        filter_name(p.filter),
        p.locale.code(),
        // The persisted query is a durable sink: a
        // credential-shaped search (`password=…` typed into
        // search) must not be written to disk verbatim.
        // Redact over the scan window past the 200-char cap,
        // then cap; benign queries keep their exact spacing.
        redact_display_capped(&p.query, 200, false),
        // A selected id that is not a valid service id (or would
        // truncate into a different one) is dropped, not persisted.
        p.selected
            .as_deref()
            .filter(|s| crate::validate_service_id(s).is_ok())
            .unwrap_or(""),
    )
}

pub fn parse_prefs(text: &str) -> Prefs {
    let mut p = Prefs::default();
    // Exact writer grammar (proof147): `key=value` LF lines, no
    // trim repair. A padded/NBSP/CRLF line does not claim its key,
    // so it cannot mask the real line; an exact key with a padded
    // or non-writer value claims the key (first-wins anti-spoof)
    // but mints no verdict. Query is data, so its edge spaces are
    // preserved exactly as the writer emitted them.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Byte budget, not a line count: the old 1024-line cap made
    // a recognisable prefs file (load cap 64 KiB, blank lines
    // allowed by `looks_like_prefs`) silently lose every key
    // after 1024 blank lines. Scanning stops once past the
    // same 64 KiB the file path enforces, so hostile text is
    // still bounded; the first line is always examined so a
    // single over-long query still sanitises to its cap.
    let mut scanned = 0usize;
    for (i, line) in text.split('\n').enumerate() {
        scanned = scanned
            .saturating_add(line.len())
            .saturating_add(usize::from(i > 0));
        if i > 0 && scanned > PREFS_MAX_BYTES {
            break;
        }
        if line.contains('\r') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if !matches!(k, "theme" | "filter" | "locale" | "query" | "selected") || !seen.insert(k) {
            continue;
        }
        match k {
            "theme" => {
                p.theme = match v {
                    "light" => Some(ThemeChoice::Light),
                    "dark" => Some(ThemeChoice::Dark),
                    "glass" => Some(ThemeChoice::Glass),
                    _ => None,
                }
            }
            "filter" => {
                if let Some(f) = parse_filter(v) {
                    p.filter = f;
                }
            }
            "locale" => {
                p.locale = match v {
                    "fr" => Locale::Fr,
                    "de" => Locale::De,
                    "es" => Locale::Es,
                    _ => Locale::En,
                }
            }
            // Same redaction as the writer: a planted prefs
            // file must not restore a credential-shaped query
            // into the search box verbatim.
            "query" => p.query = redact_display_capped(v, 200, false),
            "selected" if !v.is_empty() => {
                // Exact valid id only: a path/flag-shaped or
                // over-long value must not truncate into a
                // different service selection.
                if crate::validate_service_id(v).is_ok() {
                    p.selected = Some(v.to_string());
                }
            }
            _ => {}
        }
    }
    p
}

pub fn prefs_path() -> Option<std::path::PathBuf> {
    prefs_path_from(
        std::env::var("CRABBY_SERVICES_PREFS").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
}

/// Absolute paths only (proof36): a relative
/// `CRABBY_SERVICES_PREFS` resolved against cwd, so a
/// planted prefs file in the launch directory was read —
/// and save_prefs would write there. Empty is not a path.
fn prefs_path_from(env: Option<&str>, home: Option<&str>) -> Option<std::path::PathBuf> {
    if let Some(p) = env.filter(|p| !p.is_empty()) {
        let p = std::path::PathBuf::from(p);
        return p.is_absolute().then_some(p);
    }
    let home = std::path::PathBuf::from(home?);
    if !home.is_absolute() {
        return None;
    }
    Some(home.join(".config/crabby-services/prefs.txt"))
}

/// Prefs files are a few hundred bytes of writer output; anything
/// past this is not ours to load or to clobber.
const PREFS_MAX_BYTES: usize = 64 * 1024;

/// Read at most `PREFS_MAX_BYTES + 1` bytes from an existing prefs
/// file (the `+1` lets callers tell "exactly at the cap" from
/// "over it" without ever loading an unbounded file). The final
/// component is never followed: `O_NOFOLLOW | O_NONBLOCK` on Unix
/// (house pattern, raw values — no libc dep) closes the
/// check-then-open race for a swapped-in symlink, and keeps a
/// swapped-in FIFO from blocking the open; the opened handle is
/// fstat-checked regular before any byte is read. Non-Unix relies
/// on the `symlink_metadata` pre-check, which narrows but does not
/// eliminate the race.
fn read_prefs_bounded(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "preferences path is not a regular file",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW | O_NONBLOCK: Linux/Android vs macOS/BSD.
        // The Linux O_NONBLOCK value is O_EXCL on macOS, so
        // using it there would make a FIFO block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        opts.custom_flags(flags);
    }
    let mut f = opts.open(path)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "preferences path is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    f.by_ref()
        .take(PREFS_MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    Ok(buf)
}

/// Does this existing file parse as Crabby Services preferences?
/// Judged on the writer grammar, not on `parse_prefs` output: a
/// default-valued prefs file parses to `Prefs::default()` yet is
/// recognisably ours, while `foo=bar` also parses to the default
/// and is not. Every non-empty line must be the header or a known
/// key carrying a writer-shaped value, each key at most once.
fn looks_like_prefs(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if text.contains('\r') {
        return false;
    }
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut recognised = false;
    for line in text.split('\n') {
        if line.is_empty() {
            continue;
        }
        if line == "# crabby-services preferences" {
            if !seen.insert(line) {
                return false;
            }
            recognised = true;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return false;
        };
        if !seen.insert(k) {
            return false;
        }
        let valid = match k {
            "theme" => matches!(v, "" | "light" | "dark" | "glass"),
            "filter" => parse_filter(v).is_some(),
            "locale" => matches!(v, "en" | "fr" | "de" | "es"),
            // The writer sanitises and caps the query; a value
            // it could not have emitted is not our file.
            "query" => sanitize_text(v, 200) == v,
            "selected" => v.is_empty() || crate::validate_service_id(v).is_ok(),
            _ => false,
        };
        if !valid {
            return false;
        }
        recognised = true;
    }
    recognised
}

/// Save-side guard: an existing prefs path may only be replaced
/// when it is missing, empty, or recognisably our prefs. A
/// non-empty foreign file is refused whatever it contains — an
/// `=` in it or a size past the read cap does not make it ours —
/// and a read failure is a refusal, never a silent pass.
fn check_existing_prefs(path: &std::path::Path) -> Result<(), String> {
    let existing = match read_prefs_bounded(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            // Debug-escape the path: it comes from the
            // environment and may carry control/newline bytes
            // that must not inject into the error message.
            return Err(format!(
                "refusing to overwrite preferences path {path:?}: {e}"
            ));
        }
    };
    if existing.len() > PREFS_MAX_BYTES {
        return Err(
            "refusing to overwrite an oversized file that does not look like Crabby Services preferences"
                .into(),
        );
    }
    if !existing.is_empty() && !looks_like_prefs(&existing) {
        return Err(
            "refusing to overwrite a file that does not look like Crabby Services preferences"
                .into(),
        );
    }
    Ok(())
}

/// Every existing ancestor of `path` must be a real directory,
/// not a symlink: save refused a symlinked parent chain, but
/// load read through one, so `~/.config/crabby-services -> /else`
/// supplied prefs from a directory the user never chose.
fn prefs_parent_chain_ok(path: &std::path::Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let mut cur = std::path::PathBuf::new();
    for comp in parent.components() {
        cur.push(comp.as_os_str());
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() || !md.is_dir() {
                return false;
            }
        }
    }
    true
}

pub fn load_prefs() -> Prefs {
    let Some(path) = prefs_path() else {
        return Prefs::default();
    };
    load_prefs_at(&path)
}

fn load_prefs_at(path: &std::path::Path) -> Prefs {
    if !prefs_parent_chain_ok(path) {
        return Prefs::default();
    }
    // No-follow bounded read, strict UTF-8, writer grammar:
    // a foreign/binary file with embedded writer-shaped lines
    // must not supply prefs through the tolerant parser.
    match read_prefs_bounded(path) {
        Ok(buf) if buf.len() <= PREFS_MAX_BYTES && looks_like_prefs(&buf) => {
            match std::str::from_utf8(&buf) {
                Ok(text) => parse_prefs(text),
                Err(_) => Prefs::default(),
            }
        }
        _ => Prefs::default(),
    }
}

/// Create the prefs parent directory if needed. Refuses a
/// symlinked parent chain (writing through
/// `~/.config/crabby-services -> elsewhere` would drop the
/// prefs file, and rename over a file, in a directory the user
/// never chose), and a leaf directory we create is owner-only
/// on Unix rather than umask-default world-readable — the
/// 0600 file inside does not help if the directory listing
/// and temp names are visible to everyone. A pre-existing
/// directory's permissions are the user's choice and are
/// left alone.
fn ensure_prefs_parent(path: &std::path::Path) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if !prefs_parent_chain_ok(path) {
        return Err("refusing to save preferences through a symlinked directory".into());
    }
    #[cfg(unix)]
    let leaf_existed = std::fs::symlink_metadata(parent).is_ok();
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    // Re-check the whole chain after creation: an ancestor
    // swapped between the first check and create_dir_all
    // redirects where the directory (and rename) lands.
    if !prefs_parent_chain_ok(path) {
        return Err("preferences directory is not a real directory".into());
    }
    #[cfg(unix)]
    if !leaf_existed {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn save_prefs(p: &Prefs) -> Result<(), String> {
    let path = prefs_path().ok_or("no HOME for preferences")?;
    ensure_prefs_parent(&path)?;
    // Never rename over an existing non-regular file, and never
    // clobber a regular file that is not recognisably ours when
    // the env override points somewhere unexpected: an existing
    // non-empty file must parse as prefs, whatever it contains
    // and however large it is (bounded read, no-follow).
    check_existing_prefs(&path)?;
    // Atomic save via unique create_new temp (0600 on Unix) + fsync +
    // rename: never follows a symlink at the prefs path.
    use std::io::Write;
    let parent = path.parent().ok_or("prefs path has no parent")?;
    let mut last_err = String::new();
    for attempt in 0..16u32 {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".prefs.tmp-{}-{nonce}-{attempt}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut f) => {
                let write = f
                    .write_all(serialize_prefs(p).as_bytes())
                    .and_then(|_| f.sync_all());
                drop(f);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.to_string());
                }
                // Re-run the guard immediately before the rename:
                // a foreign file swapped in while the temp was
                // written must not be clobbered either.
                if let Err(e) = check_existing_prefs(&path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                if !prefs_parent_chain_ok(&path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err("preferences directory is not a real directory".into());
                }
                let renamed = std::fs::rename(&tmp, &path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    e.to_string()
                });
                if renamed.is_ok() {
                    // Durable rename: fsync the directory.
                    if let Ok(dir) = std::fs::File::open(parent) {
                        let _ = dir.sync_all();
                    }
                }
                return renamed;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = e.to_string(),
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(format!("could not create prefs temp file: {last_err}"))
}

fn csv_field(s: &str) -> String {
    // Strip terminal-escape/control and bidi chars (keeping the
    // structural \t/\r/\n, which quoting below neutralises) so an
    // exported CSV cannot inject escapes when viewed in a terminal.
    let cleaned: String = s
        .chars()
        .filter(|c| matches!(c, '\t' | '\r' | '\n') || (!c.is_control() && !is_format_char(*c)))
        .take(4096)
        .collect();
    let s = &cleaned;
    // Formula-injection guard: spreadsheet apps execute leading
    // = + - @ as formulas, and importers may trim leading
    // whitespace (spaces, tabs, CR) first — so `" =cmd"`,
    // `"\t=cmd"` and `"\r=cmd"` are guarded like `"=cmd"`.
    // (BOM/zero-width/bidi prefixes are already stripped by the
    // cleaning above.) The same applies after a delimiter an
    // importer might split on instead of the comma — `;` in
    // semicolon-locale spreadsheets, tab in a paste, `|` in
    // pipe-delimited imports, CR/LF as a record break: `x;=cmd`
    // must not mint a formula cell when split there, so each
    // dangerous segment gets the apostrophe text marker at its
    // start, not just the field as a whole.
    let mut guarded = String::with_capacity(s.len() + 1);
    let mut segment_start = true;
    let mut rest = s.as_str();
    while !rest.is_empty() {
        if segment_start
            && rest
                .trim_start_matches(char::is_whitespace)
                .starts_with(['=', '+', '-', '@', '|'])
        {
            guarded.push('\'');
        }
        segment_start = false;
        let mut chars = rest.char_indices();
        let (_, c) = chars.next().unwrap();
        let next = chars.next().map(|(i, _)| i).unwrap_or(rest.len());
        guarded.push(c);
        if matches!(c, ',' | ';' | '\t' | '\r' | '\n' | '|') {
            segment_start = true;
        }
        rest = &rest[next..];
    }
    // RFC 4180 quoting, extended to the alternate delimiters
    // above so `;`/tab stay inside this field under those
    // importers too; leading/trailing whitespace is quoted so it
    // survives parsers that trim unquoted fields, and a bare CR
    // can never split the record.
    if guarded.contains([',', '"', '\n', '\r', ';', '\t', '|'])
        || s.starts_with(char::is_whitespace)
        || s.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

pub fn export_csv(services: &[Service]) -> String {
    let mut out = String::from(
        "id,name,description,state,startup,load_state,active_state,sub_state,main_pid,backend,launchd_domain\n",
    );
    for s in services {
        let state = s.state.label().to_ascii_lowercase();
        let startup = s.startup.label().to_ascii_lowercase();
        let pid = s.main_pid.map(|p| p.to_string()).unwrap_or_default();
        let domain = s.launchd_domain.map(|d| d.label()).unwrap_or_default();
        // Redact-before-cap on the original field: the
        // unified pipeline scans past the 4096-char retained
        // region (sanitize-wide, so format-char padding
        // pulling a credential into the retained region is
        // seen, and a credential straddling the cap is
        // judged whole), then caps. Only when that scan
        // found nothing to redact is the CSV-structural form
        // (tab/CR/LF kept for `csv_field` quoting/formula
        // guards) retained, and only after `redact_retained`
        // verifies exactly that retained form clean.
        let field = |text: &str| {
            let redacted = redact_display_capped(text, 4096, false);
            if redacted.contains("[redact") {
                return redacted;
            }
            let retained: String = text
                .chars()
                .filter(|c| {
                    matches!(c, '\t' | '\r' | '\n') || (!c.is_control() && !is_format_char(*c))
                })
                .take(4096)
                .collect();
            let verified = redact_retained(&retained);
            if verified == retained {
                retained
            } else {
                sanitize_text(&verified, 4096)
            }
        };
        let name = field(&s.name);
        let description = field(&s.description);
        let id = field(&s.id);
        let load_state = field(&s.load_state);
        let active_state = field(&s.active_state);
        let sub_state = field(&s.sub_state);
        let row: [&str; 11] = [
            &id,
            &name,
            &description,
            &state,
            &startup,
            &load_state,
            &active_state,
            &sub_state,
            &pid,
            s.backend.label(),
            &domain,
        ];
        out.push_str(
            &row.iter()
                .map(|f| csv_field(f))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    /// Unix seconds the underlying list was captured (0 = unknown);
    /// `health()` stamps computation time, AgentApi overwrites with
    /// its list capture time.
    pub captured_at: i64,
    pub counts: Counts,
    pub unknown: usize,
    pub masked: usize,
    pub verdict: String,
}

pub fn health(services: &[Service]) -> Health {
    let counts = crate::counts(services);
    let unknown = services
        .iter()
        .filter(|s| s.state == ServiceState::Unknown)
        .count();
    let masked = services
        .iter()
        .filter(|s| s.startup == Startup::Masked)
        .count();
    let verdict = if services.is_empty() {
        "no services discovered".to_string()
    } else if counts.failed > 0 {
        format!("{} failed service(s) need attention", counts.failed)
    } else if unknown > 0 {
        format!("no failures known; {unknown} service(s) have unknown state (offline listing)")
    } else if services
        .iter()
        .any(|s| matches!(s.state, ServiceState::Starting | ServiceState::Stopping))
    {
        "no failures known; some services are still starting/stopping".to_string()
    } else {
        // Not "all healthy": stopped/paused/masked services are in
        // this list too, and state alone does not prove health.
        // Paused/masked counts ride along so the verdict does
        // not read as a clean bill for a list containing them.
        let mut verdict = "no failed or unknown-state services".to_string();
        if counts.paused > 0 {
            verdict.push_str(&format!("; {} paused", counts.paused));
        }
        if masked > 0 {
            verdict.push_str(&format!("; {masked} masked"));
        }
        verdict
    };
    Health {
        captured_at: crate::now_unix_secs(),
        counts,
        unknown,
        masked,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_services;

    #[test]
    fn consumer_alignment_named_shapes_bundle_pipeline() {
        // Consumer alignment against the merged
        // foundation: the two named services failure
        // shapes redact through this bundle pipeline
        // (auth supplement, then the shared redactor,
        // redact-before-cap) in both exec and text
        // modes, and through the direct unitfiles
        // sink, which now routes through this same
        // pipeline instead of bypassing the
        // supplement and verify repair.
        for exec in [
            "/bin/app --api_key=sekrit --private-key sekrit2 Authorization: Bearer sekrit3 https://user:sekrit4@example.test/x",
            "/bin/x Authorization: Digest username=\"u\", response=\"hunter2\", nonce=\"abc\"",
            "/bin/x --header=Authorization:Digest response=hunter2",
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(exec, 512, capped_exec);
                assert!(!out.contains("sekrit"), "{exec:?} -> {out:?}");
                assert!(!out.contains("hunter2"), "{exec:?} -> {out:?}");
                assert!(out.contains(REDACTED_MARKER), "{exec:?} -> {out:?}");
            }
        }
        // Query neighbours survive the verify repair:
        // only the credential value goes, in both
        // modes, while a planted marker glued to a
        // bare tail behind `&` still repairs whole.
        for capped_exec in [true, false] {
            let out = redact_display_capped(
                "/bin/x https://host/x?a=1&token=hunter2&y=2",
                512,
                capped_exec,
            );
            assert!(out.contains("a=1") && out.contains("y=2"), "{out:?}");
            assert!(!out.contains("hunter2"), "{out:?}");
            let planted = redact_display_capped(
                "/bin/x https://host/x?a=1&token=[redacted]&hunter2",
                512,
                capped_exec,
            );
            assert!(!planted.contains("hunter2"), "{planted:?}");
        }
        // A benign assignment filler behind a planted
        // marker does not launder a bare item behind
        // it: every following list/query item is
        // judged, whatever delimiter spelling joins
        // them, in both modes. Benign assignments
        // alone behind the marker stand, with the
        // query neighbours surviving.
        for capped_exec in [true, false] {
            for tail in [
                "&y=2&hunter2",
                ",y=2&hunter2",
                ";y=2&hunter2",
                "&y=2,hunter2",
                "&y=2;hunter2",
                "&y=2&z=3&hunter2",
                "&y:2&hunter2",
                "&y=2&&hunter2",
                ",theme=dark,hunter2",
                "&hunter2&y=2",
                "&y=2&%68unter2",
                "&y=[redacted]&hunter2",
            ] {
                let planted = redact_display_capped(
                    &format!("/bin/x https://host/x?a=1&token=[redacted]{tail}"),
                    512,
                    capped_exec,
                );
                assert!(
                    !planted.contains("hunter2"),
                    "filler twin {tail:?} mode {capped_exec} -> {planted:?}"
                );
            }
            for tail in ["&y=2", "&y=2&z=3", "&theme=dark&y=2"] {
                let out = redact_display_capped(
                    &format!("/bin/x https://host/x?a=1&token=[redacted]{tail}"),
                    512,
                    capped_exec,
                );
                assert!(
                    out.contains("a=1") && out.contains("y=2"),
                    "benign filler {tail:?} mode {capped_exec} -> {out:?}"
                );
            }
        }
        // Delimiter category, not spelling: a benign
        // assignment filler joined to a bare tail by any
        // other delimiter — ASCII, fullwidth, Arabic,
        // ideographic, or percent-encoded — repairs
        // exactly like the `&` twin, in both modes.
        for capped_exec in [true, false] {
            for tail in [
                "&y=2|hunter2",
                "&y=2/hunter2",
                "&y=2#hunter2",
                "&y=2+hunter2",
                "&y=2?hunter2",
                "&y=2:hunter2",
                "&y=2\\hunter2",
                "&y=2~hunter2",
                "&y=2=hunter2",
                "&y=2@hunter2",
                "&y=2(hunter2",
                "&y=2[hunter2",
                "&y=2{hunter2",
                "&y=2<hunter2",
                "&y=2\"hunter2",
                "&y=2'hunter2",
                "&y=2\u{ff0c}hunter2",
                "&y=2\u{ff1b}hunter2",
                "&y=2\u{ff06}hunter2",
                "&y=2\u{60c}hunter2",
                "&y=2\u{61b}hunter2",
                "&y=2\u{3001}hunter2",
                "&y=2%26hunter2",
                "&y=2%2chunter2",
                "&y=2%3bhunter2",
                "&y=2%7chunter2",
                "&y=2%2Fhunter2",
                "&y=2%2526hunter2",
                "|y=2|hunter2",
                "%26y=2%26hunter2",
                "\u{ff06}y=2\u{ff06}hunter2",
                "&y=2&z=3|hunter2",
                "&y=\"a\"|hunter2",
            ] {
                let planted = redact_display_capped(
                    &format!("/bin/x https://host/x?a=1&token=[redacted]{tail}"),
                    512,
                    capped_exec,
                );
                assert!(
                    !planted.contains("hunter2"),
                    "delimiter twin {tail:?} mode {capped_exec} -> {planted:?}"
                );
            }
            // Benign assignment neighbours stand, with
            // the query neighbours surviving:
            // identifier-joiner values, a closed quoted
            // value, and an encoded assignment
            // separator. Assignment items behind pipe,
            // encoded, and fullwidth delimiters collapse
            // fail-closed with the conflicts below.
            for tail in [
                "&y=dark-blue",
                "&y=a.b_c",
                "&y=\"a|b\"",
                "&y%3D2",
                "&y\u{ff1d}2",
            ] {
                let out = redact_display_capped(
                    &format!("/bin/x https://host/x?a=1&token=[redacted]{tail}"),
                    512,
                    capped_exec,
                );
                assert!(
                    out.contains("a=1") && out.contains(tail),
                    "benign delimiter neighbour {tail:?} mode {capped_exec} -> {out:?}"
                );
            }
        }
        // Benign conflicts, flagged not excepted:
        // ordinary unquoted values containing a
        // delimiter behind the marker collapse
        // fail-closed, because a bare segment behind a
        // delimiter inside a value is indistinguishable
        // from a laundered tail, and assignment items
        // behind non-query delimiters collapse with
        // them.
        for capped_exec in [true, false] {
            for tail in [
                "&next=/home/user",
                "&q=a|b",
                "&y=2#section",
                "|y=2",
                "%26y=2",
                "\u{ff06}y=2",
                "&y=[abc]",
                "&y=\u{201c}a|b\u{201d}",
            ] {
                let out = redact_display_capped(
                    &format!("/bin/x https://host/x?a=1&token=[redacted]{tail}"),
                    512,
                    capped_exec,
                );
                assert!(
                    !out.contains("/home/user")
                        && !out.contains("q=a")
                        && !out.contains("section")
                        && !out.contains(tail),
                    "benign conflict {tail:?} mode {capped_exec} -> {out:?}"
                );
            }
        }
        // Filler floods stay bounded and judged to
        // the last item.
        let flood = format!(
            "/bin/x https://host/x?a=1&token=[redacted]{}&hunter2",
            "&y=2".repeat(2_000)
        );
        let out = redact_display_capped(&flood, 100_000, true);
        assert!(!out.contains("hunter2"), "flood -> {out:?}");
        // A large benign multi-marker token is judged
        // once per token, not rescanned per marker:
        // linear, with a time bound, and a bare tail
        // behind the last marker still repairs.
        let benign_markers = format!("token=[redacted]{}", "&y=[redacted]".repeat(20_000));
        let started = std::time::Instant::now();
        assert!(
            !marker_residue(&benign_markers),
            "benign markers judged residue"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "multi-marker judgement rescanned: {:?}",
            started.elapsed()
        );
        let planted_markers = format!("{benign_markers}&hunter2");
        let started = std::time::Instant::now();
        assert!(marker_residue(&planted_markers), "planted tail missed");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "multi-marker judgement rescanned: {:?}",
            started.elapsed()
        );
        // Benign conflict, flagged not excepted:
        // comma/semicolon assignment fillers behind
        // the marker collapse fail-closed as list
        // continuation of the credential value,
        // unlike query `&` assignments above.
        for capped_exec in [true, false] {
            let out = redact_display_capped(
                "/bin/x https://host/x?a=1&token=[redacted],y=2;z=3",
                512,
                capped_exec,
            );
            assert!(!out.contains("y=2"), "mode {capped_exec} -> {out:?}");
        }
        // Benign neighbours stand exact through the
        // same pipeline.
        for innocent in [
            "/bin/x --verbose",
            "/bin/x --mode=akia",
            "/bin/x https://host/a%253Ab",
            "/bin/x monkey=banana",
        ] {
            assert_eq!(
                redact_display_capped(innocent, 512, true),
                innocent,
                "innocent changed"
            );
        }
    }

    #[test]
    fn prefs_roundtrip_and_garbage() {
        let p = Prefs {
            theme: Some(ThemeChoice::Dark),
            filter: StateFilter::Failed,
            query: "ssh".into(),
            selected: Some("sshd.service".into()),
            locale: Locale::Fr,
        };
        assert_eq!(parse_prefs(&serialize_prefs(&p)), p);
        let g = parse_prefs("theme=neon\nfilter=bogus\nlocale=xx\njunk\n");
        assert_eq!(g, Prefs::default());
    }

    #[test]
    fn proof95_extended_format_set_complete() {
        // Canonical extended set (proof93/94 parity): services
        // missed Mongolian separators other than 180E, the
        // object-replacement char and tag-plane start.
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{fffc}',
            '\u{e0000}',
        ] {
            assert!(is_format_char(c), "U+{:04X} not format", c as u32);
            assert_eq!(
                sanitize_text(&format!("a{c}b"), 16),
                "ab",
                "sanitize U+{:04X}",
                c as u32
            );
        }
    }

    #[test]
    fn proof36_prefs_path_absolute_only() {
        assert_eq!(prefs_path_from(Some("prefs.txt"), Some("/home/u")), None);
        assert_eq!(prefs_path_from(Some(""), Some("relative")), None);
        assert!(prefs_path_from(Some("/x/prefs.txt"), None).is_some());
        assert!(prefs_path_from(None, Some("/home/u")).is_some());
    }

    #[test]
    fn csv_escapes_and_health() {
        let mut svcs = demo_services();
        svcs[0].description = "a, \"quoted\" desc".into();
        let csv = export_csv(&svcs);
        assert!(csv.starts_with("id,name,"));
        assert!(csv.contains("\"a, \"\"quoted\"\" desc\""));
        svcs[1].description = "=2+2".into();
        assert!(export_csv(&svcs).contains("'=2+2"));
        // Whitespace-prefixed formulas + embedded CR quoting.
        // Tab/CR are delimiters too, so the segment after them
        // gets its own apostrophe: a tab-split of `'\t=cmd`
        // would otherwise still mint a formula cell.
        for (evil, guarded) in [
            (" =cmd", "\"' =cmd\""),
            ("\t=cmd", "\"'\t'=cmd\""),
            ("\r=cmd", "\"'\r'=cmd\""),
        ] {
            svcs[1].description = evil.into();
            let csv = export_csv(&svcs);
            assert!(csv.contains(guarded), "{evil:?} in {csv:?}");
        }
        svcs[1].description = "a\rb".into();
        assert!(export_csv(&svcs).contains("\"a\rb\""));
        let h = health(&svcs);
        assert_eq!(h.counts.total, svcs.len());
        assert!(h.verdict.contains("failed"));
        assert_eq!(health(&[]).verdict, "no services discovered");
    }

    #[test]
    fn health_and_csv_not_false_ready() {
        let mut svcs = demo_services();
        for s in &mut svcs {
            s.state = ServiceState::Stopped;
        }
        assert!(
            !health(&svcs)
                .verdict
                .contains("all discovered services healthy"),
            "{}",
            health(&svcs).verdict
        );
        svcs[0].description = "\u{feff}=cmd".into();
        assert!(
            export_csv(&svcs).contains("'=cmd"),
            "BOM stripped, formula guarded"
        );
        svcs[0].description = "\u{1b}[31mred".into();
        assert!(!export_csv(&svcs).contains('\u{1b}'));
        let p = parse_prefs("theme=dark\ntheme=light\nquery=first\nquery=second\n");
        assert_eq!(p.theme, Some(ThemeChoice::Dark));
        assert_eq!(p.query, "first");
    }

    #[test]
    fn locales_parse_and_differ() {
        assert_eq!(parse_locale("fr-FR"), Some(Locale::Fr));
        assert_eq!(parse_locale("de_DE"), Some(Locale::De));
        assert_eq!(parse_locale("pt"), None);
        assert_ne!(labels(Locale::Fr).running, labels(Locale::En).running);
        assert_ne!(
            labels(Locale::Es).dependencies,
            labels(Locale::De).dependencies
        );
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_prefs_selected_and_locale_shape() {
        assert_eq!(parse_prefs("selected=../../etc\n").selected, None);
        assert_eq!(parse_prefs("selected=-evil.service\n").selected, None);
        let long = format!("selected={}.service\n", "a".repeat(300));
        assert_eq!(parse_prefs(&long).selected, None);
        assert_eq!(
            parse_prefs("selected=sshd.service\n").selected.as_deref(),
            Some("sshd.service")
        );
        let p = Prefs {
            selected: Some("../../etc".into()),
            ..Prefs::default()
        };
        assert!(serialize_prefs(&p).contains("selected=\n"));
        assert_eq!(parse_locale("en-"), None);
        assert_eq!(parse_locale("en--US"), None);
        assert_eq!(parse_locale("-en"), None);
        assert_eq!(parse_locale("en_US.UTF-8"), Some(Locale::En));
        assert_eq!(parse_locale("fr-FR"), Some(Locale::Fr));
    }

    #[test]
    fn proof49_sanitize_format_chars_and_csv_formula() {
        assert_eq!(sanitize_text("a\u{200b}b\u{2060}c\u{200e}d", 64), "abcd");
        let mut svcs = crate::demo_services();
        svcs[0].description = "\u{2060}=cmd".into();
        assert!(export_csv(&svcs).contains("'=cmd"), "{}", export_csv(&svcs));
    }
}

#[cfg(test)]
mod proof64_tests {
    use super::*;
    #[test]
    fn proof64_sanitize_extended_invisible_and_csv() {
        // Extended invisible/format set (proof57 parity): ALM, MVS,
        // invisible operators/deprecated formats, interlinear
        // annotation, Hangul/braille blanks, Khmer inherent, tags.
        let s = "a\u{061c}b\u{180e}c\u{2061}d\u{206a}e\u{fff9}f\u{3164}g\u{ffa0}h\u{2800}i\u{17b4}j\u{e0041}k\u{00ad}l";
        assert_eq!(sanitize_text(s, 64), "abcdefghijkl");
        let mut svcs = crate::demo_services();
        svcs[0].description = "\u{061c}\u{2061}=cmd".into();
        assert!(export_csv(&svcs).contains("'=cmd"), "{}", export_csv(&svcs));
        assert_eq!(crate::sanitize_untrusted(s, 64), "abcdefghijkl");
    }
}

#[cfg(test)]
mod proof81_tests {
    use super::*;
    #[test]
    fn proof81_extended_format_set_parity() {
        let s =
            "a\u{34f}b\u{115f}c\u{1160}d\u{2028}e\u{2029}f\u{fe0f}g\u{1bca0}h\u{1d173}i\u{e0100}j";
        assert_eq!(sanitize_text(s, 64), "abcdefghij");
        let p = parse_prefs(&format!("query={s}\n"));
        assert_eq!(p.query, "abcdefghij");
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_char(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_char('a')));
    }
}

#[cfg(test)]
mod proof147_tests {
    use super::*;

    #[test]
    fn proof147_prefs_exact_writer_grammar_no_trim_repair() {
        // Non-canonical key lines do not claim the key; the real
        // writer-shaped line that follows still counts.
        let p = parse_prefs(
            " theme=dark\ntheme=light\n\ttheme=glass\nfilter=running\nlocale=de\nselected=dbus.service\n",
        );
        assert_eq!(p.theme, Some(ThemeChoice::Light));
        // Exact key with a padded / non-writer value claims the key
        // (first-wins anti-spoof) but mints no verdict.
        let p = parse_prefs("theme= dark\ntheme=light\nfilter= failed\nfilter=running\nlocale=fr-FR\nlocale=de\nselected= sshd.service\nselected=dbus.service\n");
        assert_eq!(p.theme, None);
        assert_eq!(p.filter, StateFilter::All);
        assert_eq!(p.locale, Locale::En);
        assert_eq!(p.selected, None);
        // Uppercase theme is not the writer spelling.
        assert_eq!(parse_prefs("theme=DARK\ntheme=light\n").theme, None);
        // CRLF is not the writer line ending; it does not claim.
        let p = parse_prefs("theme=dark\r\ntheme=light\nquery=ssh\r\nquery=dbus\n");
        assert_eq!(p.theme, Some(ThemeChoice::Light));
        assert_eq!(p.query, "dbus");
        // NBSP padding is not repaired into a key or value.
        let p = parse_prefs("\u{a0}theme=dark\ntheme=glass\n");
        assert_eq!(p.theme, Some(ThemeChoice::Glass));
        // Query is data: writer-preserved edge spaces round-trip.
        assert_eq!(parse_prefs("query= ssh \n").query, " ssh ");
        let p = Prefs {
            query: " ssh ".into(),
            ..Prefs::default()
        };
        assert_eq!(parse_prefs(&serialize_prefs(&p)).query, " ssh ");
    }

    #[test]
    fn proof147_locale_rest_segment_shape() {
        for bad in [
            "fr-FR@",
            "en_US.",
            "en_US..UTF-8",
            "en-@US",
            "en_US@euro@x",
            "en_US@euro.UTF-8",
            "en_US.UTF-8.",
            "en_US-",
            "en_US_",
        ] {
            assert_eq!(parse_locale(bad), None, "{bad}");
        }
        assert_eq!(parse_locale("en_US.UTF-8@euro"), Some(Locale::En));
        assert_eq!(parse_locale("fr-FR"), Some(Locale::Fr));
        assert_eq!(parse_locale("de_DE"), Some(Locale::De));
        assert_eq!(parse_locale("es-419"), Some(Locale::Es));
    }
}

#[cfg(test)]
mod resume_guard_tests {
    use super::*;

    fn temp_base(tag: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!(
            "crabby-services-bundle-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        base
    }

    #[test]
    fn prefs_overwrite_guard_refuses_foreign_regardless_of_equals_or_size() {
        // Writer output is recognised even when every value is
        // the default (parse_prefs alone cannot tell it from
        // garbage), and a subset of writer lines is ours too.
        assert!(looks_like_prefs(
            serialize_prefs(&Prefs::default()).as_bytes()
        ));
        assert!(looks_like_prefs(b"theme=dark\nfilter=failed\n"));
        assert!(looks_like_prefs(b"# crabby-services preferences\n"));
        // Foreign content is not prefs: an '=' does not make it
        // ours, and neither do padded/non-writer values, unknown
        // keys, duplicates, CRLF or non-UTF8.
        for foreign in [
            &b"foo=bar\n"[..],
            b"theme=neon\n",
            b"theme= dark\n",
            b"theme=dark\ntheme=light\n",
            b"theme=dark\r\n",
            b"just some text\n",
            b"\xff\xfe theme=dark\n",
            b"\n\n",
        ] {
            assert!(!looks_like_prefs(foreign), "{foreign:?}");
        }

        let base = temp_base("prefs-guard");
        let path = base.join("prefs.txt");
        // Missing and empty are replaceable.
        assert!(check_existing_prefs(&path).is_ok());
        std::fs::write(&path, b"").unwrap();
        assert!(check_existing_prefs(&path).is_ok());
        // Our own default-valued prefs are replaceable.
        std::fs::write(&path, serialize_prefs(&Prefs::default())).unwrap();
        assert!(check_existing_prefs(&path).is_ok());
        // A foreign file containing '=' is refused, intact.
        std::fs::write(&path, b"api_key=secret\n").unwrap();
        assert!(check_existing_prefs(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"api_key=secret\n");
        // Oversized is refused on a bounded read (cap + 1), not
        // loaded whole and not waved through for its size.
        std::fs::write(&path, vec![b'x'; PREFS_MAX_BYTES + 100_000]).unwrap();
        assert_eq!(
            read_prefs_bounded(&path).unwrap().len(),
            PREFS_MAX_BYTES + 1
        );
        assert!(check_existing_prefs(&path).is_err());
        // Non-regular is refused.
        assert!(check_existing_prefs(&base).is_err());
        assert!(read_prefs_bounded(&base).is_err());
        #[cfg(unix)]
        {
            // A symlinked prefs path is never read through, even
            // when the target is genuine prefs.
            let target = base.join("real-prefs.txt");
            std::fs::write(&target, serialize_prefs(&Prefs::default())).unwrap();
            let link = base.join("link-prefs.txt");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(read_prefs_bounded(&link).is_err());
            assert!(check_existing_prefs(&link).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn csv_quotes_semicolon_tab_and_guards_formula_after_delimiters() {
        let mut svcs = crate::demo_services();
        // ';' and tab stay inside the field under alternate
        // delimiter importers.
        svcs[0].description = "a;b".into();
        assert!(
            export_csv(&svcs).contains("\"a;b\""),
            "{}",
            export_csv(&svcs)
        );
        svcs[0].description = "a\tb".into();
        assert!(
            export_csv(&svcs).contains("\"a\tb\""),
            "{}",
            export_csv(&svcs)
        );
        // A formula after a delimiter gets the apostrophe marker
        // at its segment start, so splitting there cannot mint
        // a formula cell.
        for (evil, guarded) in [
            ("x;=cmd", "\"x;'=cmd\""),
            ("x; =cmd", "\"x;' =cmd\""),
            ("x\t+cmd", "\"x\t'+cmd\""),
            ("x,@cmd", "\"x,'@cmd\""),
            ("x\n-cmd", "\"x\n'-cmd\""),
            ("x|=cmd", "\"x|'=cmd\""),
        ] {
            svcs[0].description = evil.into();
            let csv = export_csv(&svcs);
            assert!(csv.contains(guarded), "{evil:?} in {csv:?}");
        }
        // Ordinary delimiter text is quoted but not apostrophised.
        svcs[0].description = "a; b".into();
        let csv = export_csv(&svcs);
        assert!(csv.contains("\"a; b\"") && !csv.contains("';"), "{csv:?}");
    }
}

#[cfg(test)]
mod services5_resume1_tests {
    use super::*;

    #[test]
    fn prefs_load_refuses_foreign_and_binary() {
        let base =
            std::env::temp_dir().join(format!("crabby-services5-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("prefs.txt");
        std::fs::write(&path, "theme=dark\nforeign=1\n").unwrap();
        assert_eq!(load_prefs_at(&path), Prefs::default());
        std::fs::write(&path, b"# crabby-services preferences\ntheme=dark\n\xff\n").unwrap();
        assert_eq!(load_prefs_at(&path), Prefs::default());
        std::fs::write(&path, "# crabby-services preferences\ntheme=dark\n").unwrap();
        assert_eq!(load_prefs_at(&path).theme, Some(ThemeChoice::Dark));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn prefs_load_refuses_symlinked_parent() {
        let base = std::env::temp_dir().join(format!(
            "crabby-services5-prefs-link-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(
            real.join("prefs.txt"),
            "# crabby-services preferences\ntheme=dark\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real, base.join("link")).unwrap();
        assert_eq!(
            load_prefs_at(&base.join("link/prefs.txt")),
            Prefs::default()
        );
        assert!(!prefs_parent_chain_ok(&base.join("link/prefs.txt")));
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod audit_resume1_tests {
    use super::*;

    #[test]
    fn locale_length_capped() {
        assert_eq!(parse_locale(&format!("en-{}", "a".repeat(200))), None);
        assert_eq!(parse_locale("en_US.UTF-8"), Some(Locale::En));
    }

    #[test]
    fn prefs_keys_after_many_blank_lines_still_parse() {
        // Recognisable prefs (blank lines allowed, within the
        // 64 KiB load cap) must not lose keys past line 1024.
        let text = format!("{}theme=dark\nquery=ssh\n", "\n".repeat(2000));
        assert!(looks_like_prefs(text.as_bytes()));
        let p = parse_prefs(&text);
        assert_eq!(p.theme, Some(ThemeChoice::Dark));
        assert_eq!(p.query, "ssh");
        // Past the byte budget scanning stops: keys after a
        // huge filler line are not reached.
        let text = format!("{}\ntheme=dark\n", "x".repeat(PREFS_MAX_BYTES + 1));
        assert_eq!(parse_prefs(&text).theme, None);
    }

    #[cfg(unix)]
    #[test]
    fn prefs_parent_created_owner_only_existing_untouched() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!(
            "crabby-services-audit-prefs-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let path = base.join("cfg/prefs.txt");
        ensure_prefs_parent(&path).unwrap();
        let mode = std::fs::metadata(base.join("cfg"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "new prefs dir is owner-only");
        // A pre-existing directory keeps the user's permissions.
        std::fs::set_permissions(base.join("cfg"), std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_prefs_parent(&path).unwrap();
        let mode = std::fs::metadata(base.join("cfg"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn csv_with_description(desc: String) -> String {
        let mut svcs = crate::demo_services();
        svcs[0].description = desc;
        export_csv(&svcs)
    }

    #[test]
    fn export_redacts_credential_past_scan_prefix() {
        // Padding past the shared redactor's scan prefix must
        // not let a late credential ride the original field
        // into the CSV (retained region is 4096 chars).
        let pad = "ordinary words here ".repeat(60); // >1200 chars
        for shape in [
            "password=hunter2",
            "Authorization: Basic hunter2",
            "Authorization: Digest hunter2",
            "Authorization: Bearer hunter2",
            "bearer=hunter2",
            "Bearer hunter2",
            "password = hunter2",
            "password=\"hunter2 secret\"",
            "password=\\\"hunter2\\\"",
            "https://user:hunter2@example.invalid/x",
            "pass%77ord=hunter2",
            "api%2dkey=hunter2",
            "Cookie: session=hunter2",
            "-u user:hunter2",
        ] {
            let csv = csv_with_description(format!("{pad}{shape}"));
            assert!(!csv.contains("hunter2"), "{shape}: {csv}");
        }
        // Format-char padding pulling the credential into the
        // retained region is judged on the retained form.
        let csv = csv_with_description(format!("{}password=hunter2", "\u{200b} ".repeat(2000)));
        assert!(!csv.contains("hunter2"), "{csv}");
    }

    #[test]
    fn export_user_option_pass_through_and_clean_long_field() {
        // `--user` makes the shared redactor pass the next
        // argument through as a bare user name, even when it
        // is itself a credential assignment.
        let csv = csv_with_description("--user password=hunter2".into());
        assert!(!csv.contains("hunter2"), "{csv}");
        let csv = csv_with_description("--user alice token=abc123 password=hunter2".into());
        assert!(!csv.contains("hunter2"), "{csv}");
        // A clean long field is retained past 512 chars, not
        // truncated by the redaction path.
        let long = "lorem ipsum dolor sit amet ".repeat(60);
        let csv = csv_with_description(long.clone());
        assert!(csv.contains(long.trim_end()), "clean field retained");
    }

    #[test]
    fn export_redacted_field_keeps_context() {
        // A marker produced by redacting a real value keeps
        // its context, benign tail included (provenance: the
        // original held no planted marker).
        let csv = csv_with_description("Cron token=hunter2 nightly".into());
        assert!(csv.contains("Cron token=[redacted] nightly"), "{csv}");
        let csv = csv_with_description("Authorization: Bearer hunter2 ok".into());
        assert!(csv.contains("Bearer [redacted] ok"), "{csv}");
        assert!(!csv.contains("hunter2"), "{csv}");
        // A planted marker shielding a bare word does not:
        // the word is repaired away.
        let csv = csv_with_description("Cron token=[redacted] hunter2".into());
        assert!(!csv.contains("hunter2"), "{csv}");
    }

    #[test]
    fn prefs_debug_redacts_query_and_selected() {
        let p = Prefs {
            query: "password=hunter2".into(),
            selected: Some("token=hunter2".into()),
            ..Prefs::default()
        };
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
    }

    #[test]
    fn health_verdict_mentions_masked_and_paused() {
        let mut svcs = crate::demo_services();
        for s in &mut svcs {
            s.state = ServiceState::Stopped;
            s.startup = Startup::Manual;
        }
        svcs[0].startup = Startup::Masked;
        svcs[1].state = ServiceState::Paused;
        let h = health(&svcs);
        assert_eq!(h.masked, 1);
        assert!(h.verdict.contains("1 masked"), "{}", h.verdict);
        assert!(h.verdict.contains("1 paused"), "{}", h.verdict);
    }
}

#[cfg(test)]
mod services_residuals_tests {
    use super::*;

    #[test]
    fn planted_marker_and_cookie_spaced_do_not_leak() {
        // A planted marker is not proof of redaction, and a
        // spaced Cookie assignment rides through Cookie mode's
        // one-token reach: none of these may keep `hunter2`
        // (whole-field collapse is acceptable).
        for shape in [
            "[redacted]hunter2",
            "[redacted]/hunter2",
            "--password [redacted] hunter2",
            "Bearer [redacted] hunter2",
            "token=[redacted] hunter2",
            "Cookie: session = hunter2",
            "Cookie: session= hunter2",
            "Cookie: session =hunter2",
            "-u password=hunter2",
            "--user session = hunter2",
        ] {
            for out in [
                redact_display_text(shape, 512),
                redact_display_capped(shape, 512, true),
                redact_retained(shape),
            ] {
                assert!(!out.contains("hunter2"), "{shape:?} -> {out:?}");
            }
        }
        // Terminated legit markers keep their context.
        assert_eq!(
            redact_display_text("token=hunter2", 512),
            "token=[redacted]"
        );
        assert_eq!(
            redact_display_text("see https://user:hunter2@example.com/x retry", 512),
            "see https://[redacted]@example.com/x retry"
        );
        assert_eq!(
            redact_display_text("the [redacted] file", 512),
            "the [redacted] file"
        );
    }

    #[test]
    fn detection_uncapped_no_short_circuit() {
        // Multi-byte prefix (byte length past the old scan
        // cap while char length stayed under the shortcut),
        // marker straddling the old 512 output cap, a long
        // single token, and a six-token spaced assignment.
        for shape in [
            format!("{} password=hunter2", "é".repeat(300)),
            format!("{} password=hunter2", "x".repeat(493)),
            format!("{}password=hunter2", "x".repeat(700)),
            format!("{} password = = = = hunter2", "pad ".repeat(200)),
        ] {
            for out in [redact_retained(&shape), redact_display_text(&shape, 4096)] {
                assert!(!out.contains("hunter2"), "{shape:.40} -> {out:.80}");
            }
        }
    }

    #[test]
    fn supplement_digest_anywhere_jwt_userinfo() {
        // Digest secret params as bare params anywhere.
        for shape in [
            "nonce=hunter2value",
            "opaque=\"hunter2value\"",
            "x?cnonce=hunter2value&y=1",
            "response = hunter2value",
            "--nonce=hunter2value",
            "\"nonce\": \"hunter2value\"",
        ] {
            let out = redact_display_text(shape, 512);
            assert!(!out.contains("hunter2"), "{shape} -> {out}");
        }
        // One-dot JWT, case-flipped head, parenthesised.
        for shape in [
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0",
            "EYJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0",
            "(eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0)",
            "jwt=(eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0) retry",
        ] {
            let out = redact_display_text(shape, 512);
            assert!(!out.contains("eyJ"), "{shape} -> {out}");
            assert!(!out.contains("EYJ"), "{shape} -> {out}");
        }
        // Userinfo without `@`, numeric password included;
        // documented port exception for host-shaped authority.
        for shape in [
            "https://user:hunter2",
            "https://user:123456",
            "https://user:123456@example.com/x",
            "https://myhost:8080",
        ] {
            let out = redact_display_text(shape, 512);
            assert!(!out.contains("hunter2"), "{shape} -> {out}");
            assert!(!out.contains("123456"), "{shape} -> {out}");
            assert!(!out.contains(":8080"), "{shape} -> {out}");
        }
        for benign in [
            "see https://example.com:8080/path monkey=banana",
            "see https://localhost:8080/path",
            "see https://127.0.0.1:8080/path",
            "see https://[::1]:8080/path",
        ] {
            let out = redact_display_text(benign, 512);
            assert!(out.contains(":8080"), "{benign} -> {out}");
        }
    }

    #[test]
    fn export_scans_past_4096_and_prefs_query_redacted() {
        let mut svcs = crate::demo_services();
        // Credential straddling the 4096 retained cap.
        svcs[0].description = format!("{} password=hunter2", "x".repeat(4080));
        let csv = export_csv(&svcs);
        assert!(!csv.contains("hunter2"), "{csv:.200}");
        // Format padding past the cap pulling the credential
        // into the retained region (sanitize-wide).
        svcs[0].description = format!("{}password=hunter2", "\u{200b}".repeat(6000));
        let csv = export_csv(&svcs);
        assert!(!csv.contains("hunter2"), "{csv:.200}");
        // Benign CSV structure survives the scan.
        svcs[0].description = "a\tb".into();
        assert!(export_csv(&svcs).contains("\"a\tb\""));

        // Serialize/parse/Debug never carry a credential query.
        let p = Prefs {
            query: "password=hunter2".into(),
            ..Prefs::default()
        };
        let text = serialize_prefs(&p);
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!parse_prefs("query=password=hunter2\n")
            .query
            .contains("hunter2"));
        assert!(!format!("{p:?}").contains("hunter2"));
        // Benign query round-trips with edge spaces intact.
        let p = Prefs {
            query: " ssh ".into(),
            ..Prefs::default()
        };
        assert_eq!(parse_prefs(&serialize_prefs(&p)).query, " ssh ");
    }

    #[test]
    fn residuals2_marker_digest_proxy_shapes() {
        for input in [
            "Bearer [redacted] ZQXW9876/tail",
            "Bearer [redacted] /ZQXW9876",
            "Bearer [redacted] / ZQXW9876",
            "token=[redacted] ZQXW9876/tail",
            "Bearer [redacted] ZQXW9876:tail",
            "Bearer [redacted] ZQXW9876=tail",
            "Digest realm: ZQXW9876, nonce=n1",
            "username=ZQXW9876, realm=r1, nonce=n1, response=rsp",
            "{\"username\":\"ZQXW9876\",\"nonce\":\"n1\"}",
            "Authentication-Info: nextnonce=\"ZQXW9876\", cnonce=\"cn\"",
            "WWW-Authenticate: Digest realm=\"r\", domain=\"/ZQXW9876\", nonce=\"n1\"",
            "Proxy-Authorization: Negotiate ZQXW9876",
            "Proxy-Authorization: CustomScheme ZQXW9876",
            "Authorization: Negotiate ZQXW9876",
        ] {
            let out = redact_display_text(input, 512);
            assert!(!out.contains("ZQXW9876"), "{input} -> {out}");
        }
        // Benign tail after a real redaction survives.
        let out = redact_display_text("Authorization: Bearer abcdefghijklmnop ok", 512);
        assert!(out.contains("ok"), "{out}");
    }
}

#[cfg(test)]
mod remy_1910_bundle_tests {
    use super::*;
    #[test]
    fn planted_marker_verify_all_pins() {
        for shape in [
            "foo= [redacted] hunter2",
            "foo= [redacted] [redacted] hunter2",
            "token=[redacted] hunter2 foo= [redacted] hunter3",
        ] {
            let out = redact_display_text(shape, 512);
            assert!(!out.contains("hunter2"), "{shape:?} -> {out:?}");
            assert!(!out.contains("hunter3"), "{shape:?} -> {out:?}");
        }
        assert_eq!(
            redact_display_text("the [redacted] file", 512),
            "the [redacted] file"
        );
    }

    #[test]
    fn remy_1923_planted_bare_short_key_pins() {
        for shape in [
            "sid [redacted] hunter2",
            "csrf [redacted] hunter2",
            "code [redacted] hunter2",
            "pass [redacted] hunter2",
            "phpsessid [redacted] hunter2",
            "backupcode [redacted] hunter2",
            "--sid [redacted] hunter2",
            "foo= [redacted] hunter2 hunter3",
            "pass == hunter2",
            "sid := hunter2",
            "pass => hunter2",
            "connect.sid [redacted] hunter2",
            "token == hunter2",
        ] {
            let out = redact_display_text(shape, 512);
            assert!(
                !out.contains("hunter2") && !out.contains("hunter3"),
                "{shape:?} -> {out:?}"
            );
            let out = redact_retained(shape);
            assert!(
                !out.contains("hunter2") && !out.contains("hunter3"),
                "retained {shape:?} -> {out:?}"
            );
        }
        assert_eq!(
            redact_display_text("the [redacted] file", 512),
            "the [redacted] file"
        );
        // Retained input is bounded fail-closed.
        let huge = "word ".repeat(5000);
        assert_eq!(redact_retained(&huge), REDACTED_MARKER);
    }

    #[test]
    fn remy_1934_planted_glued_key_pins() {
        for shape in [
            "mysid [redacted] hunter2",
            "dbpass [redacted] hunter2",
            "appcode [redacted] hunter2",
            "--mysid [redacted] hunter2",
            "mypw [redacted] hunter2",
            "myjwt [redacted] hunter2",
            "mysig [redacted] hunter2",
            "mymfa [redacted] hunter2",
            "mycert [redacted] hunter2",
            "pw [redacted] hunter2",
            "cert [redacted] hunter2",
            "mysid hunter2",
            "mypw=hunter2",
        ] {
            let out = redact_display_text(shape, 512);
            assert!(!out.contains("hunter2"), "{shape:?} -> {out:?}");
            let out = redact_retained(shape);
            assert!(!out.contains("hunter2"), "retained {shape:?} -> {out:?}");
        }
        assert_eq!(
            redact_display_text("the [redacted] file", 512),
            "the [redacted] file"
        );
    }

    #[test]
    fn remy_1941_slash_percent_display_pins() {
        for shape in [
            "https://host/mysid/hunter2",
            "mysid/hunter2",
            "mysid%3Ahunter2",
            "mys%69d%3Ahunter2",
            "https://host/x?mysid%3Ahunter2",
            "mysid%2Fhunter2",
            "mysid/[redacted] hunter2",
            "mysid%3A[redacted] hunter2",
        ] {
            let out = redact_display_text(shape, 512);
            assert!(!out.contains("hunter2"), "{shape:?} -> {out:?}");
            let out = redact_retained(shape);
            assert!(!out.contains("hunter2"), "retained {shape:?} -> {out:?}");
        }
        assert_eq!(
            redact_display_text("https://host/theme/dark", 512),
            "https://host/theme/dark"
        );
        assert_eq!(
            redact_display_text("the [redacted] file", 512),
            "the [redacted] file"
        );
    }

    #[test]
    fn remy_1952_shield_backslash_planted_double_pins() {
        for shape in [
            "theme=dark,mysid/hunter2",
            "theme=dark&mysid/hunter2",
            "theme=dark|mysid/hunter2",
            "mysid\\hunter2",
            "api\\hunter2",
            "https://host\\mysid\\hunter2",
            "mysid%5Chunter2",
            "sid%3A[redacted] hunter2",
            "password%3A[redacted] hunter2",
            "api%3A[redacted] hunter2",
            "sid%2F[redacted] hunter2",
            "sid/[redacted] hunter2",
            "password/[redacted] hunter2",
            "token/[redacted] hunter2",
            "sid\\[redacted] hunter2",
            "mysid%252Fhunter2",
            "api%252Fhunter2",
            "mysid%255Chunter2",
        ] {
            let out = redact_display_text(shape, 512);
            assert!(!out.contains("hunter2"), "{shape:?} -> {out:?}");
            let out = redact_retained(shape);
            assert!(!out.contains("hunter2"), "retained {shape:?} -> {out:?}");
        }
        assert_eq!(
            redact_display_text("https://host/theme/dark", 512),
            "https://host/theme/dark"
        );
        assert_eq!(
            redact_display_text("the [redacted] file", 512),
            "the [redacted] file"
        );
        assert_eq!(
            redact_display_text("theme/[redacted] news", 512),
            "theme/[redacted] news"
        );
    }

    #[test]
    fn services_supplement_routes_shared_home() {
        // Joined/badge/entity key spellings and union
        // supplement keys arm through the shared
        // supplement home in both modes and retained,
        // where the local auth stage and foundation
        // alone leaked them.
        for shape in [
            "bindpw-plainsecret",
            "psk-plainsecret",
            "seed-plainsecret",
            "mnemonic-plainsecret",
            "cred-plainsecret",
            "oauth-plainsecret",
            "authenticate=plainsecret",
            "password-plainsecret",
            "password\u{2605}plainsecret",
            "colleague\u{2605}plainsecret",
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(shape, 512, capped_exec);
                assert!(
                    !out.contains("plainsecret"),
                    "{shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(shape);
            assert!(
                !out.contains("plainsecret"),
                "retained {shape:?} -> {out:?}"
            );
        }
        // Benign neighbours stand exact: the shared
        // phrase/generic judgement is not routed
        // wholesale over services exec/text shapes.
        for benign in [
            "menu today",
            "Linux filesystem",
            "theme=dark",
            "monkey=banana",
            "/bin/app --verbose",
            "keyboard menu",
            "secretary menu",
            "passwordless login",
            "password-menu",
            "token-ring",
            "https://host/password-reset",
            "https://host/theme/dark",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign {benign:?} mode {capped_exec}"
                );
            }
        }
        // Benign query assignments behind a shared-judged
        // credential value survive; a bare tail behind
        // them does not.
        for capped_exec in [true, false] {
            let out = redact_display_capped(
                "/bin/x https://host/x?a=1&token=plainsecret&y=2&theme=dark",
                512,
                capped_exec,
            );
            assert!(
                out.contains("a=1") && out.contains("y=2") && out.contains("theme=dark"),
                "query neighbours mode {capped_exec} -> {out:?}"
            );
            assert!(!out.contains("plainsecret"), "{out:?}");
            let planted = redact_display_capped(
                "/bin/x https://host/x?a=1&token=plainsecret&y=2&plainsecret",
                512,
                capped_exec,
            );
            assert!(!planted.contains("plainsecret"), "{planted:?}");
        }
        // A marker inside the token does not shield the
        // non-marker material either side of it, in
        // either order; benign marker neighbours stand
        // exact.
        for shape in [
            "bindpw-plainsecret&y=[redacted]",
            "y=[redacted]&bindpw-plainsecret",
            "password\u{2605}plainsecret&y=[redacted]",
            "y=[redacted]&password\u{2605}plainsecret",
            "colleague#plainsecret&y=[redacted]",
            "bindpw-plainsecret[redacted]",
            "[redacted]bindpw-plainsecret",
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(shape, 512, capped_exec);
                assert!(
                    !out.contains("plainsecret"),
                    "marker twin {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(shape);
            assert!(
                !out.contains("plainsecret"),
                "retained marker twin {shape:?} -> {out:?}"
            );
        }
        for benign in [
            "theme=dark&y=[redacted]",
            "a=1&y=[redacted]",
            "token=[redacted]&y=2",
            "colleague#menu&y=[redacted]",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign marker neighbour {benign:?} mode {capped_exec}"
                );
            }
        }
        // Restore resurrects only benign assignments the
        // shared judgement consumed: a quoted value it
        // judged never comes back, a benign quoted or
        // unquoted assignment behind the credential does.
        for shape in ["bindpw-aaa&y=\"plainsecret\"", "bindpw-aaa&y='plainsecret'"] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(shape, 512, capped_exec);
                assert!(
                    !out.contains("plainsecret"),
                    "quoted restore {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(shape);
            assert!(
                !out.contains("plainsecret"),
                "retained quoted restore {shape:?} -> {out:?}"
            );
        }
        for (shape, neighbour) in [
            ("bindpw-aaa&y=2", "y=2"),
            ("bindpw-aaa&y=\"2\"", "y=\"2\""),
            ("bindpw-aaa&y='2'", "y='2'"),
            ("bindpw-aaa&y=\"a|b\"", "y=\"a|b\""),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(shape, 512, capped_exec);
                assert!(
                    out.contains(neighbour),
                    "benign restore {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
        }
        // ASCII badge joins judge by category like their
        // non-ASCII twins, literal and encoded; benign
        // badge neighbours stand exact. Ordinary
        // badge-joined words with a credential-shaped
        // tail arm fail-closed, flagged conflicts.
        for sep in ['#', '$', ')', '*', '>', '\\', ']', '^', '`', '}'] {
            let shape = format!("colleague{sep}plainsecret");
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains("plainsecret"),
                    "ascii badge {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(&shape);
            assert!(
                !out.contains("plainsecret"),
                "retained ascii badge {shape:?} -> {out:?}"
            );
        }
        for shape in [
            "colleague%23plainsecret",
            "colleague&#35;plainsecret",
            "colleague&num;plainsecret",
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(shape, 512, capped_exec);
                assert!(
                    !out.contains("plainsecret"),
                    "encoded badge {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
        }
        for benign in [
            "colleague#menu",
            "theme#dark",
            "colleague$menu",
            "colleague)menu",
            "colleague*menu",
            "colleague>menu",
            "colleague\\menu",
            "colleague]menu",
            "colleague^menu",
            "colleague`menu",
            "colleague}menu",
            "colleague!menu",
            "colleague|menu",
            "colleague~menu",
            "colleague+menu",
            "path\\to\\file",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign badge neighbour {benign:?} mode {capped_exec}"
                );
            }
        }

        // Backslash segment judgement: no path-shaped
        // exception drops a token from shared
        // judgement. A credential segment in tail
        // position, or any tail behind a credential-key
        // segment, arms in both modes and retained,
        // glued or spaced; genuine path segments stand
        // exact below. Ordinary segments named for a
        // credential arm fail-closed, flagged conflicts.
        for shape in [
            "password\\badge",
            "secret\\badge",
            "token\\badge",
            "password\\a",
            "oauth\\a",
            "password\\menu",
            "menu\\token\\badge",
            "colleague\\a\\plainsecret",
            "colleague\\menu\\plainsecret",
            "a\\b\\plainsecret",
            "path\\to\\plainsecret",
            "path\\to\\password",
            "password \\ badge",
            "password\\ badge",
            "password \\badge",
            "colleague \\ plainsecret",
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(shape, 512, capped_exec);
                assert!(
                    out.contains(REDACTED_MARKER)
                        && !out.contains("badge")
                        && !out.contains("plainsecret"),
                    "backslash segment {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(shape);
            assert!(
                !out.contains("badge") && !out.contains("plainsecret"),
                "retained backslash segment {shape:?} -> {out:?}"
            );
        }
        for capped_exec in [true, false] {
            let out = redact_display_capped("password\\menu", 512, capped_exec);
            assert!(
                !out.contains("menu"),
                "key segment tail mode {capped_exec} -> {out:?}"
            );
        }
        for benign in [
            "server\\share\\folder\\file.txt",
            "path \\ to \\ file",
            "colleague\\cafe\u{301}",
            "colleague\\menu\u{301}",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign path segment {benign:?} mode {capped_exec}"
                );
            }
        }
        // Restore behind a segment-judged credential
        // resurrects only benign assignments: a
        // credential-shaped value never comes back.
        for capped_exec in [true, false] {
            let out = redact_display_capped("password\\badge&y=2", 512, capped_exec);
            assert!(out.contains("y=2"), "segment restore {out:?}");
            let out = redact_display_capped("password\\badge&y=plainsecret", 512, capped_exec);
            assert!(
                !out.contains("plainsecret") && !out.contains("badge"),
                "segment restore leak mode {capped_exec} -> {out:?}"
            );
            let out = redact_display_capped("password\\badge&y=dark", 512, capped_exec);
            assert!(out.contains("y=dark"), "segment restore dark {out:?}");
        }
        // Bracket/quote/slash joins behind a key word
        // arm the tail segment; an ordinary head keeps
        // its bracketed neighbour exact. An ordinary
        // bracketed tail behind a key word arms
        // fail-closed, a flagged benign conflict.
        for shape in [
            "password(badge)",
            "password\"badge\"",
            "password[badge]",
            "password{badge}",
            "password<badge>",
            "password'badge'",
            "password/badge",
            "password(menu)",
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(shape, 512, capped_exec);
                assert!(
                    !out.contains("badge") && !out.contains("menu"),
                    "key join {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(shape);
            assert!(
                !out.contains("badge") && !out.contains("menu"),
                "retained key join {shape:?} -> {out:?}"
            );
        }
        for benign in ["colleague(badge)", "theme(dark)", "colleague[menu]"] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign key join neighbour {benign:?} mode {capped_exec}"
                );
            }
        }
        // Credential tail behind an extra segment, and
        // marker assignment items judged by separator
        // and value category: an extra segment before
        // the key, a fullwidth or spaced separator, a
        // star-decorated value, or a quoted
        // delimiter-carrying value does not launder
        // the tail in either mode or retained, behind
        // a planted marker or a genuine credential.
        // Benign segment chains and benign marker
        // assignments stand exact below; an ordinary
        // value behind a credential key arms
        // fail-closed, a flagged benign conflict.
        let tail = concat!("hun", "ter2");
        for shape in [
            format!("colleague\\menu\\password={tail}"),
            format!("colleague\\menu\\password {tail}"),
            format!("colleague\\menu\\password\u{2606}{tail}"),
            format!("colleague \\ menu \\ password = {tail}"),
            format!("token={REDACTED_MARKER}&colleague\\menu\\password={tail}"),
            format!("token={REDACTED_MARKER}&colleague\\menu\\password {tail}"),
            format!("token={REDACTED_MARKER}&colleague\\menu\\password\u{2606}{tail}"),
            format!("token={REDACTED_MARKER}&password\u{ff1a}{tail}"),
            format!("token={REDACTED_MARKER}&password\u{ff1d}{tail}"),
            format!("token={REDACTED_MARKER}&password = \u{2606}{tail}"),
            format!("token={REDACTED_MARKER}&password = {tail}\u{2606}"),
            format!("token={REDACTED_MARKER}&password=\"a|{tail}\""),
            format!("token={REDACTED_MARKER}&y=\"a|{tail}\""),
            format!("token={REDACTED_MARKER};password\u{ff1a}{tail}"),
            format!("bindpw-aaa&password\u{ff1a}{tail}"),
            format!("bindpw-aaa&y=\u{2606}{tail}"),
            format!("bindpw-aaa&y={tail}\u{2606}"),
            format!("bindpw-aaa&y=\"a|{tail}\""),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail),
                    "segment tail {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(&shape);
            assert!(
                !out.contains(tail),
                "retained segment tail {shape:?} -> {out:?}"
            );
        }
        for benign in [
            format!("token={REDACTED_MARKER}&y=2"),
            format!("theme=dark&y={REDACTED_MARKER}"),
            format!("a=1&y={REDACTED_MARKER}"),
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(&benign, 512, capped_exec),
                    benign,
                    "benign segment neighbour {benign:?} mode {capped_exec}"
                );
            }
        }

        // Final segment tail judgement: an extra
        // segment does not launder a credential-shaped
        // tail, whatever joiner category spelled the
        // chain — glued, spaced, repeated, tab/NBSP,
        // percent/entity/fullwidth, slash, or spaced
        // badge — in both modes, retained, and probe.
        // Benign final segments stand exact beside
        // them, ordinary alphabetic and filename tails
        // included.
        for shape in [
            format!("colleague\\menu\\{tail}"),
            format!("a\\b\\{tail}"),
            format!("path\\to\\{tail}"),
            format!("a\\b\\c\\d\\{tail}"),
            format!("colleague\\{tail}"),
            format!("colleague \\ {tail}"),
            format!("colleague \\ menu \\ {tail}"),
            format!("colleague \\ plainsecret"),
            format!("colleague\\ plainsecret"),
            format!("colleague \\\\ plainsecret"),
            format!("colleague %5c plainsecret"),
            format!("colleague %5c {tail}"),
            format!("colleague &#92; {tail}"),
            format!("colleague &bsol; {tail}"),
            format!("colleague \u{ff3c} {tail}"),
            format!("colleague\t\\\t{tail}"),
            format!("colleague\u{a0}\\\u{a0}{tail}"),
            format!("colleague/menu/{tail}"),
            format!("colleague/menu/plainsecret"),
            format!("colleague/{tail}"),
            format!("colleague/plainsecret"),
            format!("colleague%2f{tail}"),
            format!("colleague%2fplainsecret"),
            format!("colleague # today"),
            format!("colleague\\{tail}\u{301}"),
            format!("colleague\\menu\\{tail}&y=plainsecret"),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail) && !out.contains("plainsecret"),
                    "final segment tail {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(&shape);
            assert!(
                !out.contains(tail) && !out.contains("plainsecret"),
                "retained final segment tail {shape:?} -> {out:?}"
            );
            assert!(credential_probe(&shape), "probe final tail {shape:?}");
        }
        for benign in [
            "colleague\\menu",
            "path\\to\\file",
            "server\\share\\folder\\file.txt",
            "path \\ to \\ file",
            "path / to / file",
            "colleague / menu / file",
            "colleague # menu",
            "theme # dark",
            "colleague\\cafe\u{301}",
            "colleague \\ cafe\u{301}",
            "https://host/theme/dark",
            "https://host/password-reset",
            "menu\\today\\badge",
            "colleague\\menu\\today",
            "colleague%2ftoday",
            "colleague%5ctoday",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign final segment {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(
                redact_retained(benign),
                benign,
                "retained benign {benign:?}"
            );
            assert!(!credential_probe(benign), "probe benign {benign:?}");
        }
        // Marker-following assignment and userinfo
        // tails judge identically in capped, retained,
        // and probe; benign marker neighbours stand
        // exact.
        for shape in [
            format!("{REDACTED_MARKER}&y={tail}"),
            format!("{REDACTED_MARKER}&y%3d{tail}"),
            format!("{REDACTED_MARKER}&y\u{ff1d}{tail}"),
            format!("password\\badge&y=a@{tail}"),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail),
                    "marker tail {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            assert!(
                !redact_retained(&shape).contains(tail),
                "retained marker tail {shape:?}"
            );
            assert!(credential_probe(&shape), "probe marker tail {shape:?}");
        }
        for benign in [
            format!("{REDACTED_MARKER}&y=2"),
            format!("token={REDACTED_MARKER}&y=2"),
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(&benign, 512, capped_exec),
                    benign,
                    "benign marker neighbour {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(redact_retained(&benign), benign);
            assert!(!credential_probe(&benign));
        }
        // Tail material judges generatively across
        // identifier joiners and key position, in
        // every sink: a joiner or a key prefix/suffix
        // letter does not launder the tail behind a
        // chain, a marker, restore, or userinfo.
        // Benign filename and identifier-compound
        // tails stand exact beside them; ordinary
        // digit-bearing filename tails with no
        // extension and ordinary glued key words
        // collapse fail-closed, flagged conflicts
        // pinned armed below.
        for shape in [
            format!("colleague\\menu\\{tail}-2"),
            "colleague\\menu\\hunter-2".to_string(),
            "colleague\\menu\\hunter_2".to_string(),
            "colleague\\menu\\plain-secret".to_string(),
            "colleague\\menu\\secretplain".to_string(),
            "colleague\\menu\\plainsecretx".to_string(),
            format!("{REDACTED_MARKER}&y=hunter-2"),
            format!("{REDACTED_MARKER}&y=plain-secret"),
            "bindpw=aaa&y=hunter-2".to_string(),
            "bindpw=aaa&y=plain-secret".to_string(),
            format!("{REDACTED_MARKER}@Hunter-2"),
            format!("{REDACTED_MARKER}@hunter2.example"),
            "colleague\\menu\\file2".to_string(),
            "colleague\\menu\\report2024".to_string(),
            "colleague\\menu\\secretary".to_string(),
            "colleague\\menu\\report2024.txt".to_string(),
            "colleague\\menu\\hunter2.txt".to_string(),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains("hunter")
                        && !out.contains("plain-secret")
                        && !out.contains("secretplain")
                        && !out.contains("plainsecretx")
                        && !out.contains("file2")
                        && !out.contains("report2024")
                        && !out.contains("secretary"),
                    "generative tail {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(&shape);
            assert!(
                !out.contains("hunter") && !out.contains("secretplain"),
                "retained generative tail {shape:?} -> {out:?}"
            );
            assert!(credential_probe(&shape), "probe generative tail {shape:?}");
        }
        for benign in [
            "colleague\\menu\\file.txt".to_string(),
            "https://host/password-reset".to_string(),
            "colleague/token-ring".to_string(),
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(&benign, 512, capped_exec),
                    benign,
                    "benign generative neighbour {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(redact_retained(&benign), benign);
            assert!(!credential_probe(&benign), "probe benign {benign:?}");
        }
        // Spaced joiners judge by folded category:
        // repeated, mixed encoded, triple-encoded,
        // padded-entity, spaced encoded badge, and
        // badge glyph spellings arm as their glued
        // twins, and material behind a spaced chain
        // re-judges item by item. Benign spaced
        // neighbours stand exact.
        for shape in [
            format!("colleague \\\\ {tail}"),
            format!("colleague / / {tail}"),
            format!("colleague \\ %5c {tail}"),
            format!("colleague %25255c {tail}"),
            format!("colleague &#00092; {tail}"),
            format!("colleague &#x0005c; {tail}"),
            format!("colleague %23 {tail}"),
            format!("colleague # {tail}"),
            format!("colleague ! {tail}"),
            format!("colleague ~ {tail}"),
            format!("colleague # # {tail}"),
            format!("colleague \\ menu \\ {tail}&y=plainsecret"),
            format!("colleague \\ menu \\ menu&y={tail}"),
            format!("colleague \\ menu \\ menu&y=plainsecret"),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail) && !out.contains("plainsecret"),
                    "spaced category {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            assert!(
                !redact_retained(&shape).contains(tail),
                "retained spaced category {shape:?}"
            );
            assert!(credential_probe(&shape), "probe spaced category {shape:?}");
        }
        for benign in [
            "colleague \\ menu \\ menu&y=2",
            "colleague # menu",
            "colleague ! menu",
            "colleague ~ menu",
            "path \\ to \\ file",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign spaced neighbour {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(redact_retained(benign), benign);
            assert!(!credential_probe(benign), "probe benign spaced {benign:?}");
        }
        // Every segment judges by the same tail
        // category, whatever its position or sink:
        // an intermediate credential-shaped segment,
        // a compound segment, and a filename segment
        // arm in chain, spaced, marker, restore, and
        // userinfo alike, while benign path segments
        // stand exact beside them. Ordinary
        // digit-bearing filename tails collapse
        // fail-closed, flagged conflicts pinned above.
        for shape in [
            "colleague\\plainsecret\\menu".to_string(),
            format!("colleague\\{tail}\\menu"),
            "colleague \\ plainsecret \\ menu".to_string(),
            format!("colleague \\ {tail} \\ menu"),
            "colleague\\menu\\password-plainsecret".to_string(),
            "colleague \\ menu \\ password-plainsecret".to_string(),
            format!("{REDACTED_MARKER}@password-plainsecret"),
            "colleague\\menu\\hunter2.txt".to_string(),
            format!("{REDACTED_MARKER}&y=hunter2.txt"),
            "bindpw=aaa&y=hunter2.txt".to_string(),
            "colleague%5cplainsecret%5cmenu".to_string(),
            format!("colleague%5c{tail}%5cmenu"),
            "colleague/plainsecret/menu".to_string(),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail) && !out.contains("plainsecret") && !out.contains("hunter2"),
                    "every segment {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(&shape);
            assert!(
                !out.contains(tail) && !out.contains("plainsecret"),
                "retained every segment {shape:?} -> {out:?}"
            );
            assert!(credential_probe(&shape), "probe every segment {shape:?}");
        }
        for benign in [
            "path\\to\\file",
            "menu\\today\\badge",
            "colleague\\menu\\file.txt",
            "https://host/password-reset",
            "colleague \\ menu \\ file",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign every segment {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(redact_retained(benign), benign);
            assert!(!credential_probe(benign), "probe benign segment {benign:?}");
        }
        // Head and drive-rooted intermediate
        // segments judge by the same tail category
        // as every other position, in chain, spaced,
        // and folded spellings alike: position and a
        // drive prefix never launder credential
        // material. An ordinary digit-bearing
        // segment behind a drive prefix (`System32`)
        // collapses fail-closed, a flagged benign
        // conflict pinned armed here, while benign
        // heads and paths stand exact beside them.
        for shape in [
            format!("{tail}\\menu\\today"),
            "plainsecret\\menu\\today".to_string(),
            "password-plainsecret\\menu\\today".to_string(),
            "hunter2.txt\\menu\\today".to_string(),
            format!("{tail} \\ menu \\ today"),
            format!("{tail}%5cmenu%5ctoday"),
            format!("C:\\{tail}\\menu"),
            "C:\\plainsecret\\menu".to_string(),
            "D:\\hunter2.txt\\menu".to_string(),
            format!("C: \\ {tail} \\ menu"),
            "C:\\Windows\\System32\\spoolsv.exe".to_string(),
            // Drive/UNC/head positions with a benign
            // segment behind the credential segment:
            // no drive prefix returns its intermediates
            // to standing, in any sink.
            format!("C:\\{tail}\\menu\\today"),
            format!("C:\\colleague\\{tail}\\menu\\today"),
            format!("\\\\host\\{tail}\\menu\\today"),
            format!("\\\\host\\share\\{tail}\\menu\\today"),
            format!("{tail}\\menu"),
            format!("{tail}\\{tail}"),
            format!("colleague\\{tail}"),
            format!("{tail}\\colleague"),
            format!("colleague\\{tail}\\menu"),
            format!("\\{tail}\\menu\\today"),
            format!("\\colleague\\{tail}\\menu\\today"),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail)
                        && !out.contains("plainsecret")
                        && !out.contains("hunter2")
                        && !out.contains("System32"),
                    "head/drive segment {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            let out = redact_retained(&shape);
            assert!(
                !out.contains(tail) && !out.contains("plainsecret") && !out.contains("System32"),
                "retained head/drive segment {shape:?} -> {out:?}"
            );
            assert!(credential_probe(&shape), "probe head/drive {shape:?}");
        }
        for benign in [
            "path\\to\\file",
            "https://host/password-reset",
            "colleague\\menu\\file.txt",
            "colleague \\ menu \\ file",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign head/drive neighbour {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(redact_retained(benign), benign);
            assert!(!credential_probe(benign), "probe benign head {benign:?}");
        }
        // Truncated joiner spellings fail closed as
        // joiner material whatever residue follows:
        // a percent spelling cut short and an entity
        // spelling missing its terminator judge the
        // tail exactly as their complete twins do.
        // Residue glued to the truncated spelling
        // (`%5zz`, `&#92zz`, `&bsolzz`) is one
        // judgement position with it, never a shield
        // segment, and a named entity cut mid-name
        // (`&b`, `&bs`, `&bso`) is the same truncated
        // category across percent, numeric-entity,
        // and named-entity spellings, while benign
        // residue neighbours and ampersand prose
        // stand exact beside them.
        for shape in [
            format!("colleague %5 {tail}"),
            format!("colleague %zz {tail}"),
            format!("colleague %5z {tail}"),
            format!("colleague &#92 {tail}"),
            format!("colleague &#x5c {tail}"),
            format!("colleague &bsol {tail}"),
            format!("colleague &num {tail}"),
            format!("colleague %5zz {tail}"),
            format!("colleague %5z5 {tail}"),
            format!("colleague %zzz {tail}"),
            format!("colleague &#92zz {tail}"),
            format!("colleague &#x5czz {tail}"),
            format!("colleague &#92z {tail}"),
            format!("colleague &#x5z {tail}"),
            format!("colleague &#x {tail}"),
            format!("colleague &bsolzz {tail}"),
            format!("colleague &numzz {tail}"),
            format!("colleague &numx {tail}"),
            format!("colleague &b {tail}"),
            format!("colleague &bs {tail}"),
            format!("colleague &bso {tail}"),
            format!("colleague %5zz ; {tail}"),
            format!("colleague \\ ; {tail}"),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail),
                    "truncated joiner {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            assert!(
                !redact_retained(&shape).contains(tail),
                "retained truncated joiner {shape:?}"
            );
            assert!(credential_probe(&shape), "probe truncated joiner {shape:?}");
        }
        for benign in [
            "colleague % menu",
            "colleague %zz menu",
            "colleague %5zz menu",
            "colleague &#92zz menu",
            "colleague &bsolzz menu",
            "colleague &b menu",
            "colleague & menu",
            "fish & chips",
            "fish &chips today",
            "colleague &bsol menu",
            "colleague \\ ; menu",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign truncated neighbour {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(redact_retained(benign), benign);
            assert!(
                !credential_probe(benign),
                "probe benign truncated {benign:?}"
            );
        }
        // Residue segments judge by category whatever
        // glyphs spell them, punctuation residue judges
        // by category whatever glyph spells it, and
        // residue segments judge through without a
        // finite count: a residue segment spelled with
        // identifier joiners or non-ASCII letters, a
        // punctuation segment outside any delimiter
        // list, or one extra filler segment — or any
        // number of them — never shields the tail.
        // Benign residue neighbours and ordinary prose
        // behind a benign segment stand exact beside
        // them; an ordinary credential-shaped prose
        // word in the same sentence behind residue
        // context collapses fail-closed, a flagged
        // benign conflict bounded to that sentence —
        // the scan resets at a sentence or line
        // boundary and never expands past residue
        // context into ordinary prose.
        for shape in [
            format!("colleague %5zz.zz {tail}"),
            format!("colleague %5zz-zz {tail}"),
            format!("colleague %5zz_zz {tail}"),
            format!("colleague &#92zz.zz {tail}"),
            format!("colleague &bsolzz.zz {tail}"),
            format!("colleague %5éé {tail}"),
            format!("colleague %é {tail}"),
            format!("colleague %- {tail}"),
            format!("colleague %5zz★zz {tail}"),
            format!("colleague &b.zz {tail}"),
            format!("colleague &bs-zz {tail}"),
            format!("colleague &béé {tail}"),
            format!("colleague %5zz - {tail}"),
            format!("colleague %5zz . {tail}"),
            format!("colleague %5zz ( {tail}"),
            format!("colleague \\ - {tail}"),
            format!("colleague \\ . {tail}"),
            format!("colleague \\ ( {tail}"),
            format!("colleague %5zz - . ( {tail}"),
            format!("colleague \\ - zz {tail}"),
            format!("colleague %5zz zz {tail}"),
            format!("colleague &#92zz zz {tail}"),
            format!("colleague &b zz {tail}"),
            format!("colleague %5zz zz yy {tail}"),
            format!("colleague %5zz - zz - {tail}"),
            format!("colleague &b zz yy {tail}"),
            format!("colleague %5c - zz {tail}"),
            format!("colleague %5zz menu today {tail}"),
            format!("colleague \\ - menu today {tail}"),
            format!("colleague %5{} {tail}", "z".repeat(200)),
            format!("colleague \\ \u{ff0d} {tail}"),
            // A credential-shaped residue segment arms
            // itself; it is never consumed as a benign
            // judgement position shielding its own
            // material behind a benign tail.
            format!("colleague %5{tail}.zz menu"),
            format!("colleague &bsol{tail} menu"),
            format!("colleague &#92{tail} menu"),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail),
                    "residue category {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            assert!(
                !redact_retained(&shape).contains(tail),
                "retained residue category {shape:?}"
            );
            assert!(credential_probe(&shape), "probe residue category {shape:?}");
        }
        for benign in [
            "colleague %5zz menu",
            "fish & chips",
            "colleague %5zz menu today",
            "colleague %5zz menu today tomorrow",
            "colleague %5zz.zz menu",
            "colleague %é menu",
            "colleague %- menu",
            "colleague %5zz - menu",
            "colleague \\ - menu",
            "colleague \\ - menu today",
            "colleague \\ zz ; menu",
            "colleague \\ zz - menu",
            // Ordinary prose behind a benign chain
            // stands exact: a spaced punctuation
            // segment or a punctuation-only suffix
            // behind it is prose, not residue context,
            // however the following word is spelled.
            "colleague \\ menu - report2024",
            "colleague \\ menu; report2024",
            "colleague \\ menu. report2024",
            "colleague \\ menu - iphone15 today",
            "colleague \\ zz - report2024",
            "colleague \\ zz; report2024",
            // The residue scan is bounded to its
            // sentence and line: prose after a
            // sentence or line boundary stands exact
            // even behind true residue context.
            "colleague %5zz menu today. report2024",
            "colleague %5zz menu today; report2024",
            "colleague %5zz menu today, report2024",
            "colleague &b zz menu",
            "colleague %5c - menu",
            // Glued bracket/userinfo structure is not a
            // spaced punctuation residue segment.
            "/bin/app https://host/a%3Ab/@me?x%3Dy",
            "boom[31m redtext second line",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign residue neighbour {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(redact_retained(benign), benign);
            assert!(!credential_probe(benign), "probe benign residue {benign:?}");
        }
        // A line boundary likewise bounds the scan
        // where the line break reaches the judgement
        // (the display pipeline normalises it to a
        // space before this stage).
        assert_eq!(
            shared_supplement_tokens("colleague %5zz menu today\nreport2024"),
            "colleague %5zz menu today\nreport2024",
            "residue scan crossed a line boundary"
        );
        // Residue-segment and punctuation-segment
        // floods judge through in linear time,
        // advancing past judged material once, with
        // benign floods standing exact.
        for flood in [
            format!("colleague %5zz{} {tail}", " zz".repeat(2_000)),
            format!("colleague \\{} {tail}", " -".repeat(2_000)),
        ] {
            let started = std::time::Instant::now();
            let out = shared_supplement_tokens(&flood);
            assert!(!out.contains(tail), "residue flood tail survived");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "residue flood rescanned: {:?}",
                started.elapsed()
            );
        }
        let benign_residue_flood = format!("colleague %5zz{} menu", " menu".repeat(2_000));
        let started = std::time::Instant::now();
        assert_eq!(
            shared_supplement_tokens(&benign_residue_flood),
            benign_residue_flood,
            "benign residue flood altered"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "benign residue flood rescanned: {:?}",
            started.elapsed()
        );
        // Spaced joiners judge by folded category
        // with no literal-glyph exemption, every
        // bound fails closed, and a suffix behind a
        // spaced chain judges by assignment category
        // whatever glyph starts it. Benign spaced
        // neighbours stand exact; ordinary percent
        // prose with a credential-shaped tail
        // collapses fail-closed, a flagged conflict.
        let deep_percent = format!("colleague %{}5c {tail}", "25".repeat(12));
        let padded_entity = format!("colleague &#{}92; {tail}", "0".repeat(80));
        // Past the spelling window every bound fails
        // closed: the residue segment and the spaced
        // tail behind a long spelling still judge. An
        // ordinary tail past the window may collapse
        // with its spelling remainder, a flagged
        // benign conflict, never a standing tail.
        let long_padded_entity = format!("colleague &#{}92; {tail}", "0".repeat(300));
        let long_named_entity = format!("colleague &{}; {tail}", "a".repeat(300));
        let long_deep_percent = format!("colleague %{}5c {tail}", "25".repeat(100));
        let long_joiner_run = format!("colleague {} {tail}", "\\ ".repeat(80));
        for shape in [
            format!("colleague + {tail}"),
            format!("colleague % {tail}"),
            format!("colleague %2b {tail}"),
            format!("colleague %25 {tail}"),
            format!("colleague \u{ff0b} {tail}"),
            deep_percent,
            padded_entity,
            long_padded_entity,
            long_named_entity,
            long_deep_percent,
            long_joiner_run,
            format!("colleague \\ menu \\ today={tail}"),
            format!("colleague \\ menu \\ today:{tail}"),
            format!("colleague \\ menu \\ today&y={tail}"),
        ] {
            for capped_exec in [true, false] {
                let out = redact_display_capped(&shape, 512, capped_exec);
                assert!(
                    !out.contains(tail),
                    "spaced bound {shape:?} mode {capped_exec} -> {out:?}"
                );
            }
            assert!(
                !redact_retained(&shape).contains(tail),
                "retained spaced bound {shape:?}"
            );
            assert!(credential_probe(&shape), "probe spaced bound {shape:?}");
        }
        for benign in [
            "colleague + menu",
            "colleague % menu",
            "colleague \\ menu \\ today=dark",
            "colleague \\ menu \\ today:dark",
        ] {
            for capped_exec in [true, false] {
                assert_eq!(
                    redact_display_capped(benign, 512, capped_exec),
                    benign,
                    "benign spaced bound {benign:?} mode {capped_exec}"
                );
            }
            assert_eq!(redact_retained(benign), benign);
            assert!(
                !credential_probe(benign),
                "probe benign spaced bound {benign:?}"
            );
        }
        // Ampersand floods judge in linear time: every
        // entity scan is bounded to the spelling
        // window, never rescanning the whole material
        // run per word head, spaced or glued.
        let ampersand_flood = "a &b ".repeat(2_000);
        let started = std::time::Instant::now();
        let out = shared_supplement_tokens(&ampersand_flood);
        assert_eq!(out, ampersand_flood, "ampersand flood altered");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "ampersand flood rescanned: {:?}",
            started.elapsed()
        );
        for flood in [
            format!("b {}", "&b".repeat(2_000)),
            format!("b {}", "&bsol".repeat(2_000)),
            format!("colleague %{}5c {tail}", "25".repeat(2_000)),
        ] {
            let started = std::time::Instant::now();
            let out = shared_supplement_tokens(&flood);
            assert!(
                !out.contains(tail) || !flood.contains(tail),
                "glued flood tail survived"
            );
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "glued flood rescanned: {:?}",
                started.elapsed()
            );
        }
        // Badge chains and marker userinfo chains
        // judge in linear time, advancing past judged
        // material once.
        let badge_flood = format!("colleague{}", format!(" # {tail}").repeat(2_000));
        let started = std::time::Instant::now();
        let out = shared_supplement_tokens(&badge_flood);
        assert!(!out.contains(tail), "badge flood tail survived");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "badge chain flood rescanned: {:?}",
            started.elapsed()
        );
        let userinfo_flood = format!("{REDACTED_MARKER}{}", format!("@{tail}").repeat(2_000));
        let started = std::time::Instant::now();
        let out = shared_supplement_tokens(&userinfo_flood);
        assert!(!out.contains(tail), "userinfo flood tail survived");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "marker userinfo flood rescanned: {:?}",
            started.elapsed()
        );
        // Spaced chains judge in linear time.
        let spaced_flood = format!("colleague \\ menu \\ {tail} ").repeat(2_000);
        let started = std::time::Instant::now();
        let out = shared_supplement_tokens(&spaced_flood);
        assert!(!out.contains(tail));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "spaced chain flood rescanned: {:?}",
            started.elapsed()
        );
        // Floods stay bounded: joined-key tokens judge
        // once each, linear.
        let flood = "bindpw-plainsecret ".repeat(2_000);
        let started = std::time::Instant::now();
        let out = shared_supplement_tokens(&flood);
        assert!(!out.contains("plainsecret"));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "supplement flood rescanned: {:?}",
            started.elapsed()
        );
        // A many-distinct-items token restores in linear
        // time: judged heads and restored items are
        // tracked in sets, not rescanned per item.
        let mut distinct = String::from("bindpw-aaa");
        for i in 0..8_000 {
            distinct.push_str(&format!("&y{i}=2"));
        }
        let started = std::time::Instant::now();
        let out = shared_supplement_tokens(&distinct);
        assert!(out.contains("y7999=2"), "distinct restore tail lost");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "distinct-items restore rescanned: {:?}",
            started.elapsed()
        );
        // A gated token past the shared scan bound
        // collapses rather than standing unscanned.
        let huge = format!("bindpw-{}", "a".repeat(70_000));
        assert_eq!(shared_supplement_tokens(&huge), REDACTED_MARKER);
    }
}
