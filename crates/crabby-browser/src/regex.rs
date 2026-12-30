//! Own backtracking regular-expression engine (pure Rust, no
//! external crate) for the Crabby JS subset.
//!
//! Supported subset (labeled in `JS_ARCHITECTURE.md`): literals,
//! `.`, character classes (`[a-z]`, `[^...]`, escapes inside),
//! `\d \D \w \W \s \S`, `\b \B`, anchors `^ $`, greedy and lazy
//! quantifiers (`* + ? {n} {n,} {n,m}`), capturing, non-capturing
//! and named groups (`(?<name>...)`), alternation `|`,
//! backreferences `\1`..`\9` and `\k<name>`, lookahead
//! (`(?=...)` / `(?!...)`) and lookbehind (`(?<=...)` /
//! `(?<!...)`, variable length, evaluated backwards like JS so
//! greedy/lazy and capture order inside match the spec's
//! direction reversal), and flags `i` (case-insensitive),
//! `m` (multiline anchors), `s` (dot matches newline). Flags
//! `g`/`y` are state on the JS `RegExp` object (`lastIndex`),
//! handled by the caller in `js.rs`, which also builds the
//! `match.groups` object and expands `$<name>` replacements.
//! Unicode property escapes (`\p{...}`) and the `u`/`v` flags
//! are rejected with a SyntaxError-shaped message instead of
//! being silently mis-matched.
//!
//! Assertions are atomic and zero-width, as in JS: a positive
//! lookahead/lookbehind commits the captures of its body's
//! first success (later failure does not backtrack into the
//! body) and those captures persist; captures made while
//! probing a negative assertion never persist. A lookahead
//! body always evaluates forwards and a lookbehind body
//! always backwards, whichever direction encloses them.
//! Lookahead is a quantifiable assertion in JS (`(?=a)*` is
//! legal, unlike `(?<=a)*`); quantified matching follows the
//! spec's RepeatMatcher rules -- captures inside the repeated
//! atom are cleared at the start of each iteration, and an
//! optional iteration that matches empty is rejected (so
//! `(?=(a))*a` leaves group 1 unmatched, while the required
//! iteration of `(?=(a))+a` captures).
//!
//! Group names are JS `IdentifierName`s (reserved words allowed,
//! `\uXXXX` / `\u{...}` escapes decoded, duplicate names --
//! including in disjoint alternatives, unlike ES2025 -- and
//! unknown `\k<name>` references are SyntaxErrors). The
//! identifier check approximates Unicode `ID_Start`/`ID_Continue`
//! with Rust's `char::is_alphabetic` plus `$`/`_` for the start
//! and, for continuation, decimal-digit blocks, common combining
//! mark (Mn/Mc) blocks, connector punctuation, and ZWNJ/ZWJ;
//! exotic ID_Continue code points outside those blocks are
//! rejected. As in JS Annex B, `\k` is only a named reference
//! when the pattern contains a named group; otherwise it is the
//! literal letter `k` (and `\k` inside a class is an error when
//! the pattern has named groups).
//!
//! Matching is over Unicode scalar values (`char`s); reported
//! indices are char indices, which equal JS UTF-16 indices for
//! BMP text (astral characters count once here, twice in JS --
//! labeled subset difference).
//!
//! A step budget bounds backtracking so a hostile pattern such as
//! `(a+)+$` on a long non-matching string errors out instead of
//! hanging the browser (ReDoS guard). Related labeled caps, all
//! honest errors instead of stack-overflow aborts: group nesting
//! past 64 levels is a compile error; more than 64 remaining
//! required empty iterations of a backreference-containing atom
//! (e.g. `(?:(?=(a))(?=\1)){100000}`) error instead of recursing
//! once per iteration (backreference-free atoms are shortcut);
//! and live matcher frames past 384 error, which bounds long
//! concatenations and repetitions of non-trivial atoms.
//! Single-char/class/literal repetitions (`a+`, `\d+`,
//! `(?:abc)*`) and literal runs are scanned iteratively, so
//! they match over arbitrarily long text within the step
//! budget.

/// Hard backtracking budget per search (labeled limit).
pub const MAX_REGEX_STEPS: u64 = 2_000_000;
/// Pattern length cap (chars).
pub const MAX_PATTERN_CHARS: usize = 4_096;
/// Capture-group cap.
pub const MAX_GROUPS: usize = 64;
/// Group/assertion nesting cap. The parser, the compiled
/// tree's drop, and the matcher all recurse per nesting
/// level, so `(?:` repeated to the pattern-length cap would
/// overflow the stack (process abort) without this.
pub const MAX_PATTERN_DEPTH: usize = 64;
/// Live matcher-frame cap. Matching is continuation-passing
/// recursion: one frame per concatenation atom and per
/// repetition of a non-trivial atom, so a long concatenation
/// or `(?:ab)+` over a long string recurses with the input.
/// Past the cap the search errors honestly (like the step
/// budget) instead of aborting. Single-char and literal
/// repetitions are scanned iteratively and never hit this.
/// 384, not more: matcher frames are large (continuation
/// closures, capture snapshots), and 512 live frames
/// overflow a 2 MiB thread stack in debug builds before
/// the cap trips; the cap must trip first on any thread
/// the matcher can run on (shell threads included).
pub const MAX_MATCH_DEPTH: usize = 384;

#[derive(Clone, Debug, PartialEq)]
pub struct Match {
    /// Char index of match start.
    pub start: usize,
    /// Char index one past match end.
    pub end: usize,
    /// Capture groups 1..=n as (start, end) char ranges, `None`
    /// when the group did not participate.
    pub groups: Vec<Option<(usize, usize)>>,
    /// Named capture groups in definition order as
    /// (name, range); empty when the pattern has no named groups
    /// (JS then reports `match.groups === undefined`). A named
    /// group that did not participate has range `None`.
    pub named_groups: Vec<(String, Option<(usize, usize)>)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub ignore_case: bool,
    pub multiline: bool,
    pub dot_all: bool,
    pub global: bool,
    pub sticky: bool,
}

impl Flags {
    pub fn parse(text: &str) -> Result<Flags, String> {
        let mut flags = Flags::default();
        for ch in text.chars() {
            let slot = match ch {
                'i' => &mut flags.ignore_case,
                'm' => &mut flags.multiline,
                's' => &mut flags.dot_all,
                'g' => &mut flags.global,
                'y' => &mut flags.sticky,
                'u' | 'v' => {
                    return Err(format!("RegExp flag '{ch}' is not in the Crabby JS subset"))
                }
                'd' => {
                    return Err(
                        "RegExp flag 'd' (match indices) is not in the Crabby JS subset".into(),
                    )
                }
                other => return Err(format!("invalid RegExp flag '{other}'")),
            };
            if *slot {
                return Err(format!("duplicate RegExp flag '{ch}'"));
            }
            *slot = true;
        }
        Ok(flags)
    }

    pub fn to_string_canonical(&self) -> String {
        // JS orders flags d g i m s u v y.
        let mut out = String::new();
        if self.global {
            out.push('g');
        }
        if self.ignore_case {
            out.push('i');
        }
        if self.multiline {
            out.push('m');
        }
        if self.dot_all {
            out.push('s');
        }
        if self.sticky {
            out.push('y');
        }
        out
    }
}

#[derive(Clone, Debug)]
enum Node {
    Empty,
    Char(char),
    /// Run of unquantified literal chars, folded at parse
    /// time so a long literal pattern is one node (matched
    /// iteratively) instead of a concatenation thousands of
    /// matcher frames deep.
    Literal(Vec<char>),
    AnyChar,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        kinds: Vec<ClassKind>,
    },
    StartText,
    EndText,
    WordBoundary(bool),
    Group(usize, Box<Node>),
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
    Backref(usize),
    /// `\k<name>` before resolution to a group index (forward
    /// references are legal, so this is resolved after parsing).
    NamedBackref(String),
    /// Zero-width lookbehind; `positive` distinguishes
    /// `(?<=...)` from `(?<!...)`.
    Lookbehind {
        positive: bool,
        inner: Box<Node>,
    },
    /// Zero-width lookahead; `positive` distinguishes
    /// `(?=...)` from `(?!...)`.
    Lookahead {
        positive: bool,
        inner: Box<Node>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClassKind {
    Digit,
    NotDigit,
    Word,
    NotWord,
    Space,
    NotSpace,
}

impl ClassKind {
    fn matches(&self, ch: char) -> bool {
        match self {
            ClassKind::Digit => ch.is_ascii_digit(),
            ClassKind::NotDigit => !ch.is_ascii_digit(),
            ClassKind::Word => ch.is_alphanumeric() || ch == '_',
            ClassKind::NotWord => !(ch.is_alphanumeric() || ch == '_'),
            ClassKind::Space => ch.is_whitespace(),
            ClassKind::NotSpace => !ch.is_whitespace(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Regex {
    pub source: String,
    pub flags: Flags,
    root: Node,
    group_count: usize,
    /// Named groups as (name, 1-based group index), definition
    /// order.
    group_names: Vec<(String, usize)>,
}

struct PatternParser {
    chars: Vec<char>,
    pos: usize,
    groups: usize,
    group_names: Vec<(String, usize)>,
    /// Whether the pattern contains any named group (pre-scanned,
    /// because it decides whether `\k` is a named reference or a
    /// literal `k`, including before the named group appears).
    has_named_groups: bool,
    in_class: bool,
    /// Current group/assertion nesting (see MAX_PATTERN_DEPTH).
    depth: usize,
}

impl PatternParser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn next(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }
    fn eat(&mut self, ch: char) -> bool {
        if self.peek() == Some(ch) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_alt(&mut self) -> Result<Node, String> {
        let mut branches = vec![self.parse_concat()?];
        while self.eat('|') {
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Node::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Node, String> {
        let mut nodes: Vec<Node> = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            let node = self.parse_quantifier(atom)?;
            // Fold runs of unquantified literal chars into one
            // Literal node (see Node::Literal).
            match node {
                Node::Char(ch) => match nodes.last_mut() {
                    Some(Node::Literal(chars)) => chars.push(ch),
                    Some(Node::Char(first)) => {
                        let first = *first;
                        *nodes.last_mut().unwrap() = Node::Literal(vec![first, ch]);
                    }
                    _ => nodes.push(Node::Char(ch)),
                },
                other => nodes.push(other),
            }
        }
        match nodes.len() {
            0 => Ok(Node::Empty),
            1 => Ok(nodes.pop().unwrap()),
            _ => Ok(Node::Concat(nodes)),
        }
    }

    fn parse_quantifier(&mut self, atom: Node) -> Result<Node, String> {
        let (min, max) = match self.peek() {
            Some('*') => {
                self.pos += 1;
                (0, None)
            }
            Some('+') => {
                self.pos += 1;
                (1, None)
            }
            Some('?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some('{') => {
                // Only a quantifier if it parses as {n}, {n,} or
                // {n,m}; otherwise `{` is a literal in JS (Annex B).
                let save = self.pos;
                match self.try_parse_brace_quantifier() {
                    Some(pair) => pair,
                    None => {
                        self.pos = save;
                        return Ok(atom);
                    }
                }
            }
            _ => return Ok(atom),
        };
        // Lookahead is a quantifiable assertion in JS
        // (`(?=a)*` is legal); lookbehind and the other
        // zero-width assertions are not.
        if matches!(
            atom,
            Node::StartText | Node::EndText | Node::WordBoundary(_) | Node::Lookbehind { .. }
        ) {
            return Err("quantifier on a zero-width assertion".into());
        }
        let greedy = !self.eat('?');
        Ok(Node::Repeat {
            node: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    fn try_parse_brace_quantifier(&mut self) -> Option<(u32, Option<u32>)> {
        // self.pos at '{'
        let mut i = self.pos + 1;
        let read_num = |chars: &[char], i: &mut usize| -> Option<u32> {
            let start = *i;
            let mut value: u64 = 0;
            while let Some(ch) = chars.get(*i) {
                let Some(digit) = ch.to_digit(10) else { break };
                value = value.saturating_mul(10).saturating_add(digit as u64);
                if value > 100_000 {
                    return None;
                }
                *i += 1;
            }
            if *i == start {
                None
            } else {
                Some(value as u32)
            }
        };
        let min = read_num(&self.chars, &mut i)?;
        let max = if self.chars.get(i) == Some(&',') {
            i += 1;
            if self.chars.get(i) == Some(&'}') {
                None
            } else {
                Some(read_num(&self.chars, &mut i)?)
            }
        } else {
            Some(min)
        };
        if self.chars.get(i) != Some(&'}') {
            return None;
        }
        if let Some(max) = max {
            if max < min {
                // JS: SyntaxError, surfaced by caller as parse
                // failure of the whole pattern. Returning the pair
                // and letting compile() reject keeps one path.
                self.pos = i + 1;
                return Some((min, Some(max)));
            }
        }
        self.pos = i + 1;
        Some((min, max))
    }

    fn parse_atom(&mut self) -> Result<Node, String> {
        let ch = self.next().ok_or("unexpected end of pattern")?;
        Ok(match ch {
            '.' => Node::AnyChar,
            '^' => Node::StartText,
            '$' => Node::EndText,
            '(' => {
                enum GroupKind {
                    Capture(usize),
                    NonCapture,
                    Lookbehind(bool),
                    Lookahead(bool),
                }
                let kind = if self.eat('?') {
                    match self.next() {
                        Some(':') => GroupKind::NonCapture,
                        Some('=') => GroupKind::Lookahead(true),
                        Some('!') => GroupKind::Lookahead(false),
                        Some('<') => match self.peek() {
                            Some('=') => {
                                self.pos += 1;
                                GroupKind::Lookbehind(true)
                            }
                            Some('!') => {
                                self.pos += 1;
                                GroupKind::Lookbehind(false)
                            }
                            _ => {
                                let name = self.parse_group_name()?;
                                if self.group_names.iter().any(|(n, _)| *n == name) {
                                    return Err(format!("duplicate capture group name '{name}'"));
                                }
                                self.groups += 1;
                                if self.groups > MAX_GROUPS {
                                    return Err("too many capture groups in pattern".into());
                                }
                                self.group_names.push((name, self.groups));
                                GroupKind::Capture(self.groups)
                            }
                        },
                        other => {
                            return Err(format!(
                                "unsupported group syntax (?{}",
                                other.map(|c| c.to_string()).unwrap_or_default()
                            ))
                        }
                    }
                } else {
                    self.groups += 1;
                    if self.groups > MAX_GROUPS {
                        return Err("too many capture groups in pattern".into());
                    }
                    GroupKind::Capture(self.groups)
                };
                self.depth += 1;
                if self.depth > MAX_PATTERN_DEPTH {
                    return Err(format!(
                        "pattern nesting exceeds the {MAX_PATTERN_DEPTH}-level Crabby JS regex subset cap"
                    ));
                }
                let inner = self.parse_alt();
                self.depth -= 1;
                let inner = inner?;
                if !self.eat(')') {
                    return Err("unterminated group in pattern".into());
                }
                match kind {
                    GroupKind::Capture(index) => Node::Group(index, Box::new(inner)),
                    GroupKind::NonCapture => inner,
                    GroupKind::Lookbehind(positive) => Node::Lookbehind {
                        positive,
                        inner: Box::new(inner),
                    },
                    GroupKind::Lookahead(positive) => Node::Lookahead {
                        positive,
                        inner: Box::new(inner),
                    },
                }
            }
            '[' => self.parse_class()?,
            '\\' => self.parse_escape()?,
            '*' | '+' | '?' => {
                return Err(format!("quantifier '{ch}' has nothing to repeat"));
            }
            other => Node::Char(other),
        })
    }

    /// Parse a group name up to and including the closing `>`
    /// (the opening `<` is already consumed), decoding
    /// `\uXXXX` / `\u{...}` escapes, and validate it as a JS
    /// IdentifierName (see module docs for the approximated
    /// Unicode identifier subset).
    fn parse_group_name(&mut self) -> Result<String, String> {
        let mut name = String::new();
        loop {
            let ch = self
                .next()
                .ok_or("unterminated capture group name in pattern")?;
            match ch {
                '>' => break,
                '\\' => {
                    if !self.eat('u') {
                        return Err("invalid escape in capture group name".into());
                    }
                    let decoded = if self.eat('{') {
                        let mut value: u32 = 0;
                        let mut digits = 0;
                        while let Some(c) = self.peek() {
                            if c == '}' {
                                break;
                            }
                            let digit =
                                c.to_digit(16).ok_or("bad \\u{...} in capture group name")?;
                            value = value.saturating_mul(16).saturating_add(digit);
                            digits += 1;
                            self.pos += 1;
                        }
                        if digits == 0 || !self.eat('}') {
                            return Err("bad \\u{...} in capture group name".into());
                        }
                        char::from_u32(value)
                            .ok_or("bad \\u{...} code point in capture group name")?
                    } else {
                        let first = self.read_hex_value(4)?;
                        if (0xD800..0xDC00).contains(&first) {
                            // High surrogate: only valid paired
                            // with a following \uDC00-\uDFFF escape.
                            if !(self.eat('\\') && self.eat('u')) {
                                return Err("lone surrogate in capture group name".into());
                            }
                            let second = self.read_hex_value(4)?;
                            if !(0xDC00..0xE000).contains(&second) {
                                return Err("lone surrogate in capture group name".into());
                            }
                            let value = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                            char::from_u32(value)
                                .ok_or("bad surrogate pair in capture group name")?
                        } else {
                            char::from_u32(first).ok_or("lone surrogate in capture group name")?
                        }
                    };
                    name.push(decoded);
                }
                _ => name.push(ch),
            }
        }
        let mut chars = name.chars();
        match chars.next() {
            None => return Err("empty capture group name".into()),
            Some(first) if !is_identifier_start(first) => {
                return Err(format!("invalid capture group name '{name}'"));
            }
            _ => {}
        }
        if !chars.all(is_identifier_continue) {
            return Err(format!("invalid capture group name '{name}'"));
        }
        Ok(name)
    }

    fn read_hex_value(&mut self, count: usize) -> Result<u32, String> {
        let mut value: u32 = 0;
        for _ in 0..count {
            let ch = self.next().ok_or("bad hex escape in pattern")?;
            let digit = ch.to_digit(16).ok_or("bad hex escape in pattern")?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn parse_escape(&mut self) -> Result<Node, String> {
        let ch = self.next().ok_or("trailing backslash in pattern")?;
        Ok(match ch {
            'd' => class_node(ClassKind::Digit),
            'D' => class_node(ClassKind::NotDigit),
            'w' => class_node(ClassKind::Word),
            'W' => class_node(ClassKind::NotWord),
            's' => class_node(ClassKind::Space),
            'S' => class_node(ClassKind::NotSpace),
            'b' => Node::WordBoundary(true),
            'B' => Node::WordBoundary(false),
            'n' => Node::Char('\n'),
            'r' => Node::Char('\r'),
            't' => Node::Char('\t'),
            'f' => Node::Char('\u{000c}'),
            'v' => Node::Char('\u{000b}'),
            '0' => Node::Char('\0'),
            'x' => Node::Char(self.read_hex(2)?),
            'u' => {
                if self.eat('{') {
                    let mut value: u32 = 0;
                    let mut digits = 0;
                    while let Some(ch) = self.peek() {
                        if ch == '}' {
                            break;
                        }
                        let digit = ch.to_digit(16).ok_or("bad \\u{...} escape in pattern")?;
                        value = value.saturating_mul(16).saturating_add(digit);
                        digits += 1;
                        self.pos += 1;
                    }
                    if digits == 0 || !self.eat('}') {
                        return Err("bad \\u{...} escape in pattern".into());
                    }
                    Node::Char(char::from_u32(value).ok_or("bad \\u{...} code point")?)
                } else {
                    Node::Char(self.read_hex(4)?)
                }
            }
            'p' | 'P' => {
                return Err(
                    "unicode property escapes (\\p{...}) are not in the Crabby JS regex subset"
                        .into(),
                )
            }
            'k' => {
                if self.in_class {
                    // No named references inside a class; JS
                    // rejects `\k` there when the pattern has
                    // named groups, else it is the letter `k`.
                    if self.has_named_groups {
                        return Err(
                            "invalid escape \\k in character class (pattern has named groups)"
                                .into(),
                        );
                    }
                    Node::Char('k')
                } else if self.has_named_groups {
                    if !self.eat('<') {
                        return Err("invalid named reference \\k (expected \\k<name>)".into());
                    }
                    Node::NamedBackref(self.parse_group_name()?)
                } else {
                    // Annex B: without named groups `\k<name>`
                    // is the literal text `k<name>`; returning
                    // just `k` lets the rest parse as literals
                    // (so a quantifier binds to `>`, as in JS).
                    Node::Char('k')
                }
            }
            '1'..='9' => Node::Backref(ch as usize - '0' as usize),
            other => Node::Char(other),
        })
    }

    fn read_hex(&mut self, count: usize) -> Result<char, String> {
        let mut value: u32 = 0;
        for _ in 0..count {
            let ch = self.next().ok_or("bad hex escape in pattern")?;
            let digit = ch.to_digit(16).ok_or("bad hex escape in pattern")?;
            value = value * 16 + digit;
        }
        char::from_u32(value).ok_or_else(|| "bad hex escape code point".into())
    }

    fn parse_class(&mut self) -> Result<Node, String> {
        self.in_class = true;
        let negated = self.eat('^');
        let mut ranges: Vec<(char, char)> = Vec::new();
        let mut kinds: Vec<ClassKind> = Vec::new();
        let mut first = true;
        loop {
            let Some(ch) = self.peek() else {
                return Err("unterminated character class in pattern".into());
            };
            if ch == ']' && !first {
                self.pos += 1;
                break;
            }
            first = false;
            // One class item: either a kind escape or a char
            // (possibly the low end of a range).
            let low = if ch == '\\' {
                self.pos += 1;
                match self.parse_escape()? {
                    Node::Class { kinds: ks, .. } => {
                        kinds.extend(ks);
                        continue;
                    }
                    Node::Char(c) => c,
                    Node::WordBoundary(_) => '\u{0008}', // [\b] is backspace in JS
                    _ => return Err("unsupported escape in character class".into()),
                }
            } else {
                self.pos += 1;
                ch
            };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&c| c != ']') {
                self.pos += 1; // '-'
                let high_ch = self.next().ok_or("unterminated character class")?;
                let high = if high_ch == '\\' {
                    match self.parse_escape()? {
                        Node::Char(c) => c,
                        _ => return Err("bad range end in character class".into()),
                    }
                } else {
                    high_ch
                };
                if high < low {
                    return Err("character class range out of order".into());
                }
                ranges.push((low, high));
            } else {
                ranges.push((low, low));
            }
        }
        self.in_class = false;
        Ok(Node::Class {
            negated,
            ranges,
            kinds,
        })
    }
}

/// JS IdentifierName start, approximated (see module docs):
/// `$`, `_`, or a Unicode alphabetic character (covers ID_Start
/// letters and letter numbers, incl. Other_ID_Start samples).
fn is_identifier_start(ch: char) -> bool {
    ch == '$' || ch == '_' || ch.is_alphabetic()
}

/// JS IdentifierName continuation, approximated (see module
/// docs): identifier-start characters, decimal digits (ASCII
/// plus the main Nd blocks), common combining-mark (Mn/Mc)
/// blocks, connector punctuation (Pc), and ZWNJ/ZWJ. Other
/// numeric characters (e.g. superscript two, category No) are
/// not ID_Continue and are rejected, as in JS.
fn is_identifier_continue(ch: char) -> bool {
    if is_identifier_start(ch) || ch == '\u{200c}' || ch == '\u{200d}' {
        return true;
    }
    let cp = ch as u32;
    const RANGES: &[(u32, u32)] = &[
        // Decimal digits (Nd) beyond ASCII.
        (0x0030, 0x0039),
        (0x0660, 0x0669),
        (0x06F0, 0x06F9),
        (0x07C0, 0x07C9),
        (0x0966, 0x096F),
        (0x09E6, 0x09EF),
        (0x0A66, 0x0A6F),
        (0x0AE6, 0x0AEF),
        (0x0B66, 0x0B6F),
        (0x0BE6, 0x0BEF),
        (0x0C66, 0x0C6F),
        (0x0CE6, 0x0CEF),
        (0x0D66, 0x0D6F),
        (0x0DE6, 0x0DEF),
        (0x0E50, 0x0E59),
        (0x0ED0, 0x0ED9),
        (0x0F20, 0x0F29),
        (0x1040, 0x1049),
        (0x1090, 0x1099),
        (0x17E0, 0x17E9),
        (0x1810, 0x1819),
        (0x1946, 0x194F),
        (0x19D0, 0x19D9),
        (0x1A80, 0x1A89),
        (0x1A90, 0x1A99),
        (0x1B50, 0x1B59),
        (0x1BB0, 0x1BB9),
        (0x1C40, 0x1C49),
        (0x1C50, 0x1C59),
        (0xA620, 0xA629),
        (0xA8D0, 0xA8D9),
        (0xA900, 0xA909),
        (0xA9D0, 0xA9D9),
        (0xA9F0, 0xA9F9),
        (0xAA50, 0xAA59),
        (0xABF0, 0xABF9),
        (0xFF10, 0xFF19),
        // Combining marks (Mn/Mc), common blocks.
        (0x0300, 0x036F),
        (0x0483, 0x0489),
        (0x0591, 0x05BD),
        (0x05BF, 0x05BF),
        (0x05C1, 0x05C2),
        (0x05C4, 0x05C7),
        (0x0610, 0x061A),
        (0x064B, 0x065F),
        (0x0670, 0x0670),
        (0x06D6, 0x06DC),
        (0x0E31, 0x0E31),
        (0x0E34, 0x0E3A),
        (0x0E47, 0x0E4E),
        (0x1AB0, 0x1AFF),
        (0x1DC0, 0x1DFF),
        (0x20D0, 0x20FF),
        (0x3099, 0x309A),
        (0xFE00, 0xFE0F),
        (0xFE20, 0xFE2F),
        // Connector punctuation (Pc) beyond `_`.
        (0x203F, 0x2040),
        (0x2054, 0x2054),
        (0xFE33, 0xFE34),
        (0xFE4D, 0xFE4F),
        (0xFF3F, 0xFF3F),
        (0xFF65, 0xFF65),
    ];
    RANGES.iter().any(|(lo, hi)| *lo <= cp && cp <= *hi)
}

/// Whether the pattern contains a named group `(?<name>...)`
/// (not lookbehind), skipping escapes and character classes.
/// This decides the Annex B `\k` reading before parsing starts,
/// since `\k<name>` may precede the group it references.
fn pattern_has_named_groups(chars: &[char]) -> bool {
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 2,
            '[' => {
                i += 1;
                if chars.get(i) == Some(&'^') {
                    i += 1;
                }
                // A `]` immediately after `[`/`[^` is a literal.
                if chars.get(i) == Some(&']') {
                    i += 1;
                }
                while i < chars.len() && chars[i] != ']' {
                    if chars[i] == '\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1; // past ']' (or end)
            }
            '(' if chars.get(i + 1) == Some(&'?')
                && chars.get(i + 2) == Some(&'<')
                && !matches!(chars.get(i + 3), Some('=') | Some('!')) =>
            {
                return true;
            }
            _ => i += 1,
        }
    }
    false
}

fn class_node(kind: ClassKind) -> Node {
    Node::Class {
        negated: false,
        ranges: Vec::new(),
        kinds: vec![kind],
    }
}

impl Regex {
    pub fn compile(source: &str, flags_text: &str) -> Result<Regex, String> {
        let flags = Flags::parse(flags_text)?;
        if source.chars().take(MAX_PATTERN_CHARS + 1).count() > MAX_PATTERN_CHARS {
            return Err("pattern exceeds the Crabby JS regex subset cap".into());
        }
        let chars: Vec<char> = source.chars().collect();
        let has_named_groups = pattern_has_named_groups(&chars);
        let mut parser = PatternParser {
            chars,
            pos: 0,
            groups: 0,
            group_names: Vec::new(),
            has_named_groups,
            in_class: false,
            depth: 0,
        };
        let mut root = parser.parse_alt()?;
        if parser.pos != parser.chars.len() {
            return Err(format!(
                "unexpected '{}' in pattern",
                parser.chars[parser.pos]
            ));
        }
        validate_and_resolve(&mut root, parser.groups, &parser.group_names)?;
        Ok(Regex {
            source: if source.is_empty() {
                "(?:)".into()
            } else {
                source.to_string()
            },
            flags,
            root,
            group_count: parser.groups,
            group_names: parser.group_names,
        })
    }

    pub fn group_count(&self) -> usize {
        self.group_count
    }

    /// Named groups as (name, 1-based group index), definition
    /// order; empty when the pattern has no named groups.
    pub fn group_names(&self) -> &[(String, usize)] {
        &self.group_names
    }

    /// Leftmost match at or after char index `from`. With the
    /// sticky flag the match must start exactly at `from`.
    /// Returns `Err` only when the step budget is exhausted.
    pub fn find_from(&self, text: &str, from: usize) -> Result<Option<Match>, String> {
        let chars: Vec<char> = text.chars().collect();
        self.find_in_chars(&chars, from)
    }

    pub fn find_in_chars(&self, chars: &[char], from: usize) -> Result<Option<Match>, String> {
        let mut steps: u64 = 0;
        let start_limit = if self.flags.sticky {
            from.min(chars.len())
        } else {
            chars.len()
        };
        let mut start = from.min(chars.len());
        loop {
            let mut captures: Vec<Option<(usize, usize)>> = vec![None; self.group_count + 1];
            let matched_end = std::rc::Rc::new(std::cell::Cell::new(None));
            let sink = matched_end.clone();
            let matcher = Matcher {
                text: chars,
                flags: self.flags,
                backward: false,
            };
            let ok = matcher.run(
                &self.root,
                start,
                &mut captures,
                &mut steps,
                std::rc::Rc::new(move |end, _caps, _steps| {
                    sink.set(Some(end));
                    Ok(true)
                }),
            )?;
            let matched_end = matched_end.get();
            if ok {
                let end = matched_end.unwrap_or(start);
                return Ok(Some(Match {
                    start,
                    end,
                    groups: captures[1..].to_vec(),
                    named_groups: self
                        .group_names
                        .iter()
                        .map(|(name, index)| (name.clone(), captures[*index]))
                        .collect(),
                }));
            }
            if start >= start_limit {
                return Ok(None);
            }
            start += 1;
        }
    }

    pub fn is_match(&self, text: &str) -> bool {
        matches!(self.find_from(text, 0), Ok(Some(_)))
    }
}

/// Validate backreferences/quantifiers and resolve
/// `\k<name>` nodes to numbered backreferences (forward
/// references to later named groups are legal in JS).
fn validate_and_resolve(
    node: &mut Node,
    groups: usize,
    group_names: &[(String, usize)],
) -> Result<(), String> {
    match node {
        Node::Backref(index) => {
            if *index > groups {
                Err(format!("backreference \\{index} has no matching group"))
            } else {
                Ok(())
            }
        }
        Node::NamedBackref(name) => {
            let index = group_names
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, index)| *index)
                .ok_or_else(|| format!("invalid named capture referenced \\k<{name}>"))?;
            *node = Node::Backref(index);
            Ok(())
        }
        Node::Group(_, inner) => validate_and_resolve(inner, groups, group_names),
        Node::Lookbehind { inner, .. } | Node::Lookahead { inner, .. } => {
            validate_and_resolve(inner, groups, group_names)
        }
        Node::Concat(nodes) | Node::Alt(nodes) => {
            for node in nodes {
                validate_and_resolve(node, groups, group_names)?;
            }
            Ok(())
        }
        Node::Repeat { node, min, max, .. } => {
            if let Some(max) = max {
                if max < min {
                    return Err("quantifier {n,m} with m < n".into());
                }
            }
            validate_and_resolve(node, groups, group_names)
        }
        _ => Ok(()),
    }
}

fn chars_equal(a: char, b: char, ignore_case: bool) -> bool {
    if a == b {
        return true;
    }
    if !ignore_case {
        return false;
    }
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(&b);
    }
    a.to_lowercase().eq(b.to_lowercase())
}

/// Case-insensitive class-range membership for one char,
/// folding once instead of once per range.
fn class_range_matches(ranges: &[(char, char)], ch: char, ignore_case: bool) -> bool {
    if ranges.iter().any(|(lo, hi)| *lo <= ch && ch <= *hi) {
        return true;
    }
    if !ignore_case {
        return false;
    }
    if ch.is_ascii() {
        let lower = ch.to_ascii_lowercase();
        let upper = ch.to_ascii_uppercase();
        return ranges
            .iter()
            .any(|(lo, hi)| (*lo <= lower && lower <= *hi) || (*lo <= upper && upper <= *hi));
    }
    let lower = ch.to_lowercase().next();
    let upper = ch.to_uppercase().next();
    ranges.iter().any(|(lo, hi)| {
        lower.is_some_and(|c| *lo <= c && c <= *hi) || upper.is_some_and(|c| *lo <= c && c <= *hi)
    })
}

fn is_word(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Continuation: given the position after this node and the
/// captures so far, try to match the rest of the pattern.
/// Returning `Ok(false)` asks the caller to backtrack.
type Cont<'a> = std::rc::Rc<
    dyn Fn(usize, &mut Vec<Option<(usize, usize)>>, &mut u64) -> Result<bool, String> + 'a,
>;

/// Inclusive range of capture-group indices occurring anywhere
/// inside `node` (including inside nested assertions), or
/// `None` when it contains no group. Group indices are assigned
/// in opening-paren order, so a subtree's groups are contiguous.
fn capture_range(node: &Node) -> Option<(usize, usize)> {
    fn walk(node: &Node, range: &mut Option<(usize, usize)>) {
        match node {
            Node::Group(index, inner) => {
                *range = Some(match *range {
                    Some((lo, hi)) => (lo.min(*index), hi.max(*index)),
                    None => (*index, *index),
                });
                walk(inner, range);
            }
            Node::Lookbehind { inner, .. } | Node::Lookahead { inner, .. } => walk(inner, range),
            Node::Concat(nodes) | Node::Alt(nodes) => {
                for node in nodes {
                    walk(node, range);
                }
            }
            Node::Repeat { node, .. } => walk(node, range),
            _ => {}
        }
    }
    let mut range = None;
    walk(node, &mut range);
    range
}

/// Whether `node` contains a backreference anywhere inside it
/// (including inside nested assertions). Such an atom's match
/// can depend on capture state, so a required empty iteration
/// of it is not automatically idempotent (see `run_repeat`).
fn contains_backref(node: &Node) -> bool {
    match node {
        Node::Backref(_) | Node::NamedBackref(_) => true,
        Node::Group(_, inner) | Node::Lookbehind { inner, .. } | Node::Lookahead { inner, .. } => {
            contains_backref(inner)
        }
        Node::Concat(nodes) | Node::Alt(nodes) => nodes.iter().any(contains_backref),
        Node::Repeat { node, .. } => contains_backref(node),
        _ => false,
    }
}

struct Matcher<'a> {
    text: &'a [char],
    flags: Flags,
    /// Matching direction: `false` consumes forwards from `pos`,
    /// `true` consumes backwards ending at `pos` (lookbehind
    /// bodies, evaluated right-to-left exactly as JS specifies:
    /// concatenations run in reverse, quantifiers extend
    /// leftwards, captures record (min, max) of entry/exit).
    backward: bool,
}

thread_local! {
    /// Live matcher frames on this thread (see MAX_MATCH_DEPTH).
    /// A counter, not a parameter, because continuations are
    /// opaque closures; it is restored on every exit path by
    /// the run/run_repeat wrappers.
    static MATCH_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn enter_match_frame() -> Result<(), String> {
    MATCH_DEPTH.with(|depth| {
        if depth.get() >= MAX_MATCH_DEPTH {
            return Err(format!(
                "regex match nesting exceeds the {MAX_MATCH_DEPTH}-frame Crabby JS subset cap"
            ));
        }
        depth.set(depth.get() + 1);
        Ok(())
    })
}

fn leave_match_frame() {
    MATCH_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
}

impl<'a> Matcher<'a> {
    fn run(
        &self,
        node: &'a Node,
        pos: usize,
        captures: &mut Vec<Option<(usize, usize)>>,
        steps: &mut u64,
        cont: Cont<'a>,
    ) -> Result<bool, String> {
        enter_match_frame()?;
        let out = self.run_inner(node, pos, captures, steps, cont);
        leave_match_frame();
        out
    }

    fn run_inner(
        &self,
        node: &'a Node,
        pos: usize,
        captures: &mut Vec<Option<(usize, usize)>>,
        steps: &mut u64,
        cont: Cont<'a>,
    ) -> Result<bool, String> {
        *steps += 1;
        if *steps > MAX_REGEX_STEPS {
            return Err("regex step budget exceeded (Crabby JS subset ReDoS guard)".into());
        }
        let text = self.text;
        let flags = self.flags;
        let backward = self.backward;
        // The char this node would consume and the position after
        // consuming it, in the current direction.
        let consume = |pos: usize| -> Option<(char, usize)> {
            if backward {
                pos.checked_sub(1).map(|at| (text[at], at))
            } else if pos < text.len() {
                Some((text[pos], pos + 1))
            } else {
                None
            }
        };
        Ok(match node {
            Node::Empty => cont(pos, captures, steps)?,
            Node::Char(expected) => match consume(pos) {
                Some((ch, next)) => {
                    chars_equal(ch, *expected, flags.ignore_case) && cont(next, captures, steps)?
                }
                None => false,
            },
            Node::Literal(chars) => {
                let len = chars.len();
                let start = if backward {
                    match pos.checked_sub(len) {
                        Some(start) => start,
                        None => return Ok(false),
                    }
                } else if pos + len > text.len() {
                    return Ok(false);
                } else {
                    pos
                };
                let equal = chars.iter().enumerate().all(|(i, expected)| {
                    chars_equal(text[start + i], *expected, flags.ignore_case)
                });
                let next = if backward { start } else { pos + len };
                equal && cont(next, captures, steps)?
            }
            Node::AnyChar => match consume(pos) {
                Some((ch, next)) => (flags.dot_all || ch != '\n') && cont(next, captures, steps)?,
                None => false,
            },
            Node::Class {
                negated,
                ranges,
                kinds,
            } => {
                let Some((ch, next)) = consume(pos) else {
                    return Ok(false);
                };
                let mut inside = kinds.iter().any(|kind| kind.matches(ch));
                if !inside {
                    inside = class_range_matches(ranges, ch, flags.ignore_case);
                }
                (inside != *negated) && cont(next, captures, steps)?
            }
            Node::StartText => {
                (pos == 0 || (flags.multiline && text[pos - 1] == '\n'))
                    && cont(pos, captures, steps)?
            }
            Node::EndText => {
                let at_end = pos == text.len()
                    || (pos + 1 == text.len() && text[pos] == '\n' && !flags.multiline);
                let at_line_end = flags.multiline && pos < text.len() && text[pos] == '\n';
                (at_end || at_line_end) && cont(pos, captures, steps)?
            }
            Node::WordBoundary(want) => {
                let before = pos > 0 && is_word(text[pos - 1]);
                let after = pos < text.len() && is_word(text[pos]);
                ((before != after) == *want) && cont(pos, captures, steps)?
            }
            Node::Group(index, inner) => {
                let saved = captures[*index];
                let index = *index;
                let start = pos;
                let outer = cont.clone();
                let inner_cont: Cont<'a> = std::rc::Rc::new(move |end, caps, steps| {
                    let previous = caps[index];
                    // Backwards (lookbehind) entry is the capture
                    // end and exit its start.
                    caps[index] = Some((start.min(end), start.max(end)));
                    let matched = outer(end, caps, steps)?;
                    if !matched {
                        caps[index] = previous;
                    }
                    Ok(matched)
                });
                let result = self.run(inner, pos, captures, steps, inner_cont)?;
                if !result {
                    captures[index] = saved;
                }
                result
            }
            Node::Concat(nodes) => {
                let first = if backward { nodes.len() } else { 0 };
                self.run_concat(nodes, first, pos, captures, steps, cont)?
            }
            Node::Alt(branches) => {
                let mut result = false;
                for branch in branches {
                    let saved = captures.clone();
                    if self.run(branch, pos, captures, steps, cont.clone())? {
                        result = true;
                        break;
                    }
                    *captures = saved;
                }
                result
            }
            Node::Repeat {
                node,
                min,
                max,
                greedy,
            } => {
                // Capture-free fixed-width atoms (char, class,
                // literal) repeat iteratively: the CPS path
                // recurses once per iteration, so `a+` over a
                // long string would overflow the stack long
                // before the step budget trips.
                if matches!(
                    node.as_ref(),
                    Node::Char(_) | Node::AnyChar | Node::Class { .. } | Node::Literal(_)
                ) {
                    self.run_repeat_simple(node, *min, *max, *greedy, pos, captures, steps, cont)?
                } else {
                    self.run_repeat(
                        node,
                        *min,
                        *max,
                        *greedy,
                        0,
                        pos,
                        captures,
                        steps,
                        cont,
                        capture_range(node),
                        !contains_backref(node),
                    )?
                }
            }
            Node::Backref(index) => match captures[*index] {
                Some((start, end)) => {
                    let len = end - start;
                    // The captured text, in forward order, must
                    // sit immediately after `pos` (forward) or
                    // immediately before it (lookbehind).
                    let at = if backward {
                        match pos.checked_sub(len) {
                            Some(at) => at,
                            None => return Ok(false),
                        }
                    } else if pos + len > text.len() {
                        return Ok(false);
                    } else {
                        pos
                    };
                    let equal = (0..len)
                        .all(|i| chars_equal(text[at + i], text[start + i], flags.ignore_case));
                    let next = if backward { at } else { pos + len };
                    equal && cont(next, captures, steps)?
                }
                // Unmatched group backreference matches empty (JS).
                None => cont(pos, captures, steps)?,
            },
            // Resolved to `Backref` at compile time; unreachable
            // in a compiled pattern, treated as no-match rather
            // than panicking if that invariant ever breaks.
            Node::NamedBackref(_) => false,
            Node::Lookbehind { positive, inner } | Node::Lookahead { positive, inner } => {
                // The body always evaluates in its own direction
                // from `pos` -- lookahead forwards, lookbehind
                // backwards -- even nested inside an assertion
                // of the other kind, under the same shared step
                // budget. The assertion itself is zero-width in
                // either enclosing direction: matching resumes
                // at `pos`.
                let probe_matcher = Matcher {
                    text,
                    flags,
                    backward: matches!(node, Node::Lookbehind { .. }),
                };
                if *positive {
                    // Assertions are atomic in JS: the body's
                    // first (greedy/lazy-ordered) success commits
                    // its captures, and failure of the rest of
                    // the pattern does not backtrack into the
                    // body for another way of matching. Captures
                    // made inside a positive assertion persist.
                    let mut probe = captures.clone();
                    let probe_cont: Cont<'a> = std::rc::Rc::new(|_end, _caps, _steps| Ok(true));
                    if !probe_matcher.run(inner, pos, &mut probe, steps, probe_cont)? {
                        return Ok(false);
                    }
                    let saved = captures.clone();
                    *captures = probe;
                    let result = cont(pos, captures, steps)?;
                    if !result {
                        *captures = saved;
                    }
                    result
                } else {
                    // Probe on a capture clone: captures inside a
                    // negative assertion never persist (prior
                    // captures are untouched either), and a
                    // budget error propagates instead of reading
                    // as "no match".
                    let mut probe = captures.clone();
                    let probe_cont: Cont<'a> = std::rc::Rc::new(|_end, _caps, _steps| Ok(true));
                    let found = probe_matcher.run(inner, pos, &mut probe, steps, probe_cont)?;
                    !found && cont(pos, captures, steps)?
                }
            }
        })
    }

    fn run_concat(
        &self,
        nodes: &'a [Node],
        index: usize,
        pos: usize,
        captures: &mut Vec<Option<(usize, usize)>>,
        steps: &mut u64,
        cont: Cont<'a>,
    ) -> Result<bool, String> {
        // Forward: `index` is the next node to match. Backward
        // (lookbehind): nodes run right-to-left, so `index` is
        // how many leading nodes remain and the next node is
        // `nodes[index - 1]`.
        let (node_index, next_index) = if self.backward {
            if index == 0 {
                return cont(pos, captures, steps);
            }
            (index - 1, index - 1)
        } else {
            if index >= nodes.len() {
                return cont(pos, captures, steps);
            }
            (index, index + 1)
        };
        // Rebuild a matcher view inside the continuation: it only
        // needs text+flags+direction, all Copy-sized.
        let text = self.text;
        let flags = self.flags;
        let backward = self.backward;
        let rest: Cont<'a> = std::rc::Rc::new(move |end, caps, steps| {
            Matcher {
                text,
                flags,
                backward,
            }
            .run_concat(nodes, next_index, end, caps, steps, cont.clone())
        });
        self.run(&nodes[node_index], pos, captures, steps, rest)
    }

    /// Iterative repetition of a capture-free fixed-width
    /// atom (`a+`, `\d{2,}`, `(?:abc)*`): scan the longest
    /// run once, then offer counts to the continuation in
    /// greedy (descending) or lazy (ascending) order, which
    /// is exactly the CPS path's backtracking order for an
    /// atom whose match at a position is deterministic.
    /// Steps are charged per scanned char and per count
    /// offered, keeping the ReDoS budget honest.
    #[allow(clippy::too_many_arguments)]
    fn run_repeat_simple(
        &self,
        node: &'a Node,
        min: u32,
        max: Option<u32>,
        greedy: bool,
        pos: usize,
        captures: &mut Vec<Option<(usize, usize)>>,
        steps: &mut u64,
        cont: Cont<'a>,
    ) -> Result<bool, String> {
        let text = self.text;
        let flags = self.flags;
        let width = match node {
            Node::Literal(chars) => chars.len(),
            _ => 1,
        };
        // Does one iteration match ending/starting at `at`
        // (forward: atom occupies text[at..at+width];
        // backward: text[at-width..at])?
        let iteration_matches = |at: usize| -> bool {
            let start = if self.backward {
                match at.checked_sub(width) {
                    Some(start) => start,
                    None => return false,
                }
            } else {
                if at + width > text.len() {
                    return false;
                }
                at
            };
            match node {
                Node::Char(expected) => chars_equal(text[start], *expected, flags.ignore_case),
                Node::AnyChar => flags.dot_all || text[start] != '\n',
                Node::Class {
                    negated,
                    ranges,
                    kinds,
                } => {
                    let ch = text[start];
                    let mut inside = kinds.iter().any(|kind| kind.matches(ch));
                    if !inside {
                        inside = class_range_matches(ranges, ch, flags.ignore_case);
                    }
                    inside != *negated
                }
                Node::Literal(chars) => chars.iter().enumerate().all(|(i, expected)| {
                    chars_equal(text[start + i], *expected, flags.ignore_case)
                }),
                _ => false,
            }
        };
        let limit = max.map(|max| max as usize).unwrap_or(usize::MAX);
        let mut count = 0usize;
        let mut at = pos;
        while count < limit && iteration_matches(at) {
            count += 1;
            at = if self.backward {
                at - width
            } else {
                at + width
            };
        }
        *steps += count as u64 + 1;
        if *steps > MAX_REGEX_STEPS {
            return Err("regex step budget exceeded (Crabby JS subset ReDoS guard)".into());
        }
        if count < min as usize {
            return Ok(false);
        }
        let end_for = |n: usize| {
            if self.backward {
                pos - n * width
            } else {
                pos + n * width
            }
        };
        if greedy {
            let mut n = count;
            loop {
                *steps += 1;
                if *steps > MAX_REGEX_STEPS {
                    return Err("regex step budget exceeded (Crabby JS subset ReDoS guard)".into());
                }
                if cont(end_for(n), captures, steps)? {
                    return Ok(true);
                }
                if n == min as usize {
                    return Ok(false);
                }
                n -= 1;
            }
        } else {
            let mut n = min as usize;
            loop {
                *steps += 1;
                if *steps > MAX_REGEX_STEPS {
                    return Err("regex step budget exceeded (Crabby JS subset ReDoS guard)".into());
                }
                if cont(end_for(n), captures, steps)? {
                    return Ok(true);
                }
                if n == count {
                    return Ok(false);
                }
                n += 1;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_repeat(
        &self,
        node: &'a Node,
        min: u32,
        max: Option<u32>,
        greedy: bool,
        count: u32,
        pos: usize,
        captures: &mut Vec<Option<(usize, usize)>>,
        steps: &mut u64,
        cont: Cont<'a>,
        atom_captures: Option<(usize, usize)>,
        empty_idempotent: bool,
    ) -> Result<bool, String> {
        enter_match_frame()?;
        let out = self.run_repeat_inner(
            node,
            min,
            max,
            greedy,
            count,
            pos,
            captures,
            steps,
            cont,
            atom_captures,
            empty_idempotent,
        );
        leave_match_frame();
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn run_repeat_inner(
        &self,
        node: &'a Node,
        min: u32,
        max: Option<u32>,
        greedy: bool,
        count: u32,
        pos: usize,
        captures: &mut Vec<Option<(usize, usize)>>,
        steps: &mut u64,
        cont: Cont<'a>,
        // Capture groups inside the repeated atom, cleared at
        // the start of each iteration (JS RepeatMatcher).
        atom_captures: Option<(usize, usize)>,
        // The atom contains no backreference, so its match at a
        // given position cannot depend on capture state and a
        // required empty iteration repeats identically.
        empty_idempotent: bool,
    ) -> Result<bool, String> {
        *steps += 1;
        if *steps > MAX_REGEX_STEPS {
            return Err("regex step budget exceeded (Crabby JS subset ReDoS guard)".into());
        }
        let can_more = max.is_none_or(|max| count < max);
        let text = self.text;
        let flags = self.flags;
        let backward = self.backward;
        let try_more = |captures: &mut Vec<Option<(usize, usize)>>,
                        steps: &mut u64|
         -> Result<bool, String> {
            if !can_more {
                return Ok(false);
            }
            // JS RepeatMatcher clears the atom's captures at
            // the start of every iteration, so a group set
            // by an earlier iteration (or referenced by a
            // backreference in a later one) does not leak
            // through an iteration that does not set it.
            if let Some((lo, hi)) = atom_captures {
                for slot in &mut captures[lo..=hi] {
                    *slot = None;
                }
            }
            let outer = cont.clone();
            let again: Cont<'a> = std::rc::Rc::new(move |end, caps, steps| {
                if end == pos && count >= min {
                    // An optional iteration that matches empty
                    // is rejected in JS (the empty check):
                    // backtrack into the atom for a consuming
                    // alternative, else stop repeating. This
                    // is why `(?=(a))*a` and `(?=(a))?a` leave
                    // group 1 unmatched while `(?=(a))+a`
                    // captures -- and it prevents unbounded
                    // zero-width looping.
                    return Ok(false);
                }
                if end == pos && empty_idempotent && count + 1 < min {
                    // Remaining required iterations start at
                    // the same position with the atom's
                    // captures cleared again; with no
                    // backreference to observe capture state
                    // each repeats this iteration identically,
                    // so proceed directly instead of recursing
                    // once per required iteration (e.g.
                    // `(?=a){100000}`).
                    return outer(end, caps, steps);
                }
                if end == pos && count + 1 < min && min - count > 64 {
                    // A backreference-containing atom's
                    // required empty iterations can each
                    // observe different capture state, so
                    // they cannot be shortcut above; recursing
                    // once per remaining iteration for a huge
                    // `min` would overflow the stack on a
                    // short text. Error honestly instead
                    // (labeled subset limit, like the step
                    // budget).
                    return Err(
                        "regex required empty iterations exceed the Crabby JS subset cap".into(),
                    );
                }
                Matcher {
                    text,
                    flags,
                    backward,
                }
                .run_repeat(
                    node,
                    min,
                    max,
                    greedy,
                    count + 1,
                    end,
                    caps,
                    steps,
                    outer.clone(),
                    atom_captures,
                    empty_idempotent,
                )
            });
            Matcher {
                text,
                flags,
                backward,
            }
            .run(node, pos, captures, steps, again)
        };
        if count < min {
            return try_more(captures, steps);
        }
        if greedy {
            let saved = captures.clone();
            if try_more(captures, steps)? {
                return Ok(true);
            }
            *captures = saved;
            cont(pos, captures, steps)
        } else {
            let saved = captures.clone();
            if cont(pos, captures, steps)? {
                return Ok(true);
            }
            *captures = saved;
            try_more(captures, steps)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_insensitive_class_folds_ascii_and_unicode() {
        assert!(Regex::compile("[k]", "i").unwrap().is_match("K"));
        // Kelvin sign lowercases to k.
        assert!(Regex::compile("[k]", "i").unwrap().is_match("\u{212a}"));
        assert!(Regex::compile("[A-Z]", "i").unwrap().is_match("q"));
        assert!(!Regex::compile("[A-Z]", "").unwrap().is_match("q"));
        assert!(Regex::compile("AbC", "i").unwrap().is_match("aBc"));
    }

    fn find(pattern: &str, flags: &str, text: &str) -> Option<Match> {
        Regex::compile(pattern, flags)
            .unwrap()
            .find_from(text, 0)
            .unwrap()
    }

    fn slice(text: &str, range: (usize, usize)) -> String {
        text.chars().skip(range.0).take(range.1 - range.0).collect()
    }

    #[test]
    fn literals_classes_and_quantifiers() {
        let m = find(r"\d{2,4}", "", "abc12345").unwrap();
        assert_eq!(slice("abc12345", (m.start, m.end)), "1234");
        let m = find(r"[a-c]+", "", "xyzabcab").unwrap();
        assert_eq!(slice("xyzabcab", (m.start, m.end)), "abcab");
        let m = find(r"[^0-9]+", "", "123abc456").unwrap();
        assert_eq!(slice("123abc456", (m.start, m.end)), "abc");
        let m = find(r"colou?r", "", "color").unwrap();
        assert_eq!(m.end - m.start, 5);
        assert!(find(r"^a+$", "", "aaa").is_some());
        assert!(find(r"^a+$", "", "aaab").is_none());
    }

    #[test]
    fn groups_alternation_backrefs_lazy() {
        let m = find(r"(\w+)@(\w+)\.com", "", "mail me at bob@example.com!").unwrap();
        assert_eq!(
            slice("mail me at bob@example.com!", m.groups[0].unwrap()),
            "bob"
        );
        assert_eq!(
            slice("mail me at bob@example.com!", m.groups[1].unwrap()),
            "example"
        );
        let m = find(r"(cat|dog)s?", "", "hot dogs").unwrap();
        assert_eq!(slice("hot dogs", (m.start, m.end)), "dogs");
        let m = find(r"<(.+?)>", "", "<a><b>").unwrap();
        assert_eq!(slice("<a><b>", (m.start, m.end)), "<a>");
        let m = find(r"(\w)\1", "", "hello").unwrap();
        assert_eq!(slice("hello", (m.start, m.end)), "ll");
        let m = find(r"(?:ab)+", "", "xababab").unwrap();
        assert_eq!(slice("xababab", (m.start, m.end)), "ababab");
        assert_eq!(m.groups.len(), 0);
    }

    #[test]
    fn flags_boundaries_and_dot() {
        assert!(find("hello", "i", "say HELLO").is_some());
        assert!(find(r"\bcat\b", "", "concatenate").is_none());
        assert!(find(r"\bcat\b", "", "a cat!").is_some());
        assert!(find("a.b", "", "a\nb").is_none());
        assert!(find("a.b", "s", "a\nb").is_some());
        let m = find("^b", "m", "a\nb").unwrap();
        assert_eq!(m.start, 2);
        let re = Regex::compile("a+", "y").unwrap();
        assert!(re.find_from("baaa", 1).unwrap().is_some());
        assert!(re.find_from("baaa", 0).unwrap().is_none());
    }

    #[test]
    fn unsupported_and_invalid_patterns_error() {
        assert!(Regex::compile("(?=a", "").is_err());
        assert!(Regex::compile("(?!a", "").is_err());
        assert!(Regex::compile(r"\p{L}+", "").is_err());
        assert!(Regex::compile("a", "u").is_err());
        assert!(Regex::compile("(a", "").is_err());
        assert!(Regex::compile("[z-a]", "").is_err());
        assert!(Regex::compile("a{3,2}", "").is_err());
        assert!(Regex::compile("*a", "").is_err());
        assert!(Regex::compile(r"\2", "").is_err());
    }

    #[test]
    fn catastrophic_pattern_hits_step_budget() {
        let re = Regex::compile(r"(a+)+$", "").unwrap();
        let text = format!("{}b", "a".repeat(40));
        assert!(re.find_from(&text, 0).is_err());
    }

    fn named(m: &Match, text: &str, name: &str) -> Option<String> {
        m.named_groups
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, range)| range.map(|range| slice(text, range)))
    }

    #[test]
    fn named_groups_and_named_backrefs() {
        let text = "2026-12-16";
        let m = find(r"(?<year>\d{4})-(?<month>\d{2})-(?<day>\d{2})", "", text).unwrap();
        assert_eq!(named(&m, text, "year").as_deref(), Some("2026"));
        assert_eq!(named(&m, text, "month").as_deref(), Some("12"));
        assert_eq!(named(&m, text, "day").as_deref(), Some("16"));
        // Named groups are also numbered groups, in order.
        assert_eq!(slice(text, m.groups[0].unwrap()), "2026");
        let re = Regex::compile(r"(?<y>\d+)-(?<m>\d+)", "").unwrap();
        assert_eq!(
            re.group_names(),
            &[("y".to_string(), 1), ("m".to_string(), 2)]
        );
        // Backreference, including case-insensitive and forward.
        assert!(find(r#"(?<q>['"]).*?\k<q>"#, "", "say 'hi' yo").is_some());
        assert!(find(r#"(?<q>['"]).*?\k<q>"#, "", "say 'hi\" yo").is_none());
        assert!(find(r"(?<w>ab)\k<w>", "i", "ABab").is_some());
        // Forward reference compiles; the backreference is
        // still unmatched when reached, so it matches empty
        // (JS: /\k<a>(?<a>b)/ matches "b" in "bb").
        let m = find(r"\k<a>(?<a>b)", "", "bb").unwrap();
        assert_eq!(slice("bb", (m.start, m.end)), "b");
        // A named group in a non-taken alternative is present
        // with no range; no named groups means an empty list.
        let m = find(r"(?<x>a)|b", "", "b").unwrap();
        assert_eq!(m.named_groups, vec![("x".to_string(), None)]);
        assert!(find(r"(a)", "", "a").unwrap().named_groups.is_empty());
        // Mixed named/unnamed numbering follows opening parens.
        let m = find(r"(a)(?<b>b)(c)", "", "abc").unwrap();
        assert_eq!(named(&m, "abc", "b").as_deref(), Some("b"));
        assert_eq!(slice("abc", m.groups[2].unwrap()), "c");
    }

    #[test]
    fn named_group_name_validation_and_annex_b_k() {
        for bad in [
            r"(?<a>x)(?<a>y)",  // duplicate
            r"(?<a>x)|(?<a>y)", // duplicate, disjoint alternatives
            r"(?<>x)",          // empty name
            r"(?<1a>x)",        // starts with a digit
            r"(?<a-b>x)",       // hyphen not identifier-continue
            r"(?<a b>x)",       // space
            r"(?<a",            // unterminated
            r"(?<a>x)\k<b>",    // unknown named reference
            r"(?<a>x)\k",       // bare \k with named groups
            r"(?<a>x)[\k]",     // \k in class with named groups
            r"[\k](?<a>x)",     // ... even before the group
            r"(?<\u0031a>x)",   // escaped digit start
            r"(?<a²>x)",        // superscript two is not ID_Continue
        ] {
            assert!(Regex::compile(bad, "").is_err(), "should reject {bad}");
        }
        // Annex B: no named groups, so \k<name> is literal text
        // and a quantifier binds to the closing `>`.
        let m = find(r"\k<a>+", "", "k<a>>").unwrap();
        assert_eq!(slice("k<a>>", (m.start, m.end)), "k<a>>");
        assert!(find(r"\k", "", "k").is_some());
        assert!(find(r"[\k]", "", "k").is_some());
        // A `(?<` inside a class or escaped is not a named group.
        assert!(find(r"[(?<a>]\k<b>", "", "ak<b>").is_some());
        assert!(find(r"\(\?<a>x\k<b>", "", "(?<a>xk<b>").is_some());
    }

    #[test]
    fn unicode_group_names() {
        for (pattern, name) in [
            (r"(?<café>x)", "café"),
            (r"(?<αβ>x)", "αβ"),
            (r"(?<变量>x)", "变量"),
            (r"(?<$_1>x)", "$_1"),
            (r"(?<if>x)", "if"), // reserved words are IdentifierNames
            (r"(?<\u0061>x)", "a"),
            (r"(?<a\u0301>x)", "a\u{301}"), // combining acute
            ("(?<a\u{301}>x)", "a\u{301}"),
            ("(?<a\u{200d}b>x)", "a\u{200d}b"), // ZWJ continuation
            (r"(?<\u{1D4B3}>x)", "\u{1D4B3}"),  // astral escape
            (r"(?<a\u0661>x)", "a\u{661}"),     // Arabic-Indic digit
            ("(?<a\u{203f}b>x)", "a\u{203f}b"), // connector punctuation
        ] {
            let m = find(pattern, "", "x").unwrap_or_else(|| panic!("should match {pattern}"));
            assert_eq!(named(&m, "x", name).as_deref(), Some("x"), "{pattern}");
        }
        // Escaped and literal spellings of one name collide.
        assert!(Regex::compile(r"(?<a>x)(?<\u0061>y)", "").is_err());
        // \k accepts the escaped spelling too.
        assert!(find(r"(?<a>x)\k<\u0061>", "", "xx").is_some());
    }

    #[test]
    fn lookbehind_positive_negative_and_variable_length() {
        let m = find(r"(?<=\$)\d+", "", "price $42 and 7").unwrap();
        assert_eq!(slice("price $42 and 7", (m.start, m.end)), "42");
        assert!(find(r"(?<=\$)\d+", "", "price 42").is_none());
        // Variable length is legal in JS lookbehind.
        let m = find(r"(?<=\d+)px", "", "width 128px").unwrap();
        assert_eq!(slice("width 128px", (m.start, m.end)), "px");
        let m = find(r"(?<!\d)\d", "", "a1").unwrap();
        assert_eq!(m.start, 1);
        // The first digit has no digit before it, so it matches.
        assert_eq!(find(r"(?<!\d)\d", "", "12").unwrap().start, 0);
        assert!(find(r"(?<!\d+)x", "", "1x").is_none());
        assert!(find(r"(?<!\d+)x", "", "ax").is_some());
        // At the very start there is nothing behind.
        assert!(find(r"(?<=a)b", "", "b").is_none());
        assert!(find(r"(?<!a)b", "", "b").is_some());
        // Classes, anchors and boundaries inside lookbehind.
        assert!(find(r"(?<=[A-Z])x", "", "Ax").is_some());
        assert!(find(r"(?<=^a)b", "", "ab").is_some());
        assert!(find(r"(?<=a$)b", "", "ab").is_none());
        assert!(find(r"(?<=\ba)b", "", "ab").is_some());
        // Nested lookbehind.
        assert!(find(r"(?<=(?<=a)b)c", "", "abc").is_some());
        assert!(find(r"(?<=(?<=x)b)c", "", "abc").is_none());
        // Quantifying an assertion is a SyntaxError, as in JS.
        assert!(Regex::compile(r"(?<=a)+b", "").is_err());
        assert!(Regex::compile(r"(?<!a)*b", "").is_err());
        // Lookbehind sees text before the search start offset
        // (e.g. a global/sticky lastIndex), as in JS.
        let re = Regex::compile(r"(?<=\d)\d", "y").unwrap();
        assert_eq!(re.find_from("a12", 2).unwrap().unwrap().start, 2);
    }

    #[test]
    fn lookbehind_captures_match_js_direction() {
        // Greedy extends leftwards, lazy stays closest, exactly
        // like a JS engine evaluating the body backwards.
        let m = find(r"(?<=(a+))b", "", "aaab").unwrap();
        assert_eq!(slice("aaab", m.groups[0].unwrap()), "aaa");
        let m = find(r"(?<=(a+?))b", "", "aaab").unwrap();
        assert_eq!(slice("aaab", m.groups[0].unwrap()), "a");
        // Concatenation captures in textual order.
        let m = find(r"(?<=(a)(b))c", "", "abc").unwrap();
        assert_eq!(slice("abc", m.groups[0].unwrap()), "a");
        assert_eq!(slice("abc", m.groups[1].unwrap()), "b");
        // Reversed evaluation order: (a*) is tried before (a+)
        // when scanning backwards, so it takes the larger share.
        let m = find(r"(?<=(a+)(a*))b", "", "aaab").unwrap();
        assert_eq!(slice("aaab", m.groups[0].unwrap()), "a");
        assert_eq!(slice("aaab", m.groups[1].unwrap()), "aa");
        // Alternation with a capture that must span both chars.
        let m = find(r"(?<=(a|ab))c", "", "abc").unwrap();
        assert_eq!(slice("abc", m.groups[0].unwrap()), "ab");
        // Named group inside lookbehind lands in named_groups.
        let m = find(r"(?<=(?<n>\d+))px", "", "12px").unwrap();
        assert_eq!(named(&m, "12px", "n").as_deref(), Some("12"));
        // Backreference inside lookbehind is evaluated in
        // reverse order too (JS: this matches "ab" because \1
        // is tried before (a) captures, so it matches empty).
        assert!(find(r"(?<=(a)\1)b", "", "ab").is_some());
        assert!(find(r"(?<=(?<x>a)\k<x>)b", "", "ab").is_some());
        // A capture made inside lookbehind can be referenced
        // by a named backreference after it.
        let m = find(r"(?<=(?<n>\d))\k<n>", "", "11").unwrap();
        assert_eq!((m.start, m.end), (1, 2));
        // Captures inside a negative lookbehind do not persist.
        let m = find(r"(?<!(a))b", "", "xb").unwrap();
        assert_eq!(m.groups, vec![None]);
        // Assertions are atomic: the body commits to its first
        // success and the rest failing does not backtrack into
        // it (JS: /(?<=(a+))\1b/ does not match "aaab").
        assert!(find(r"(?<=(a+))\1b", "", "aaab").is_none());
        let m = find(r"(?<=(a+))ab", "", "aaab").unwrap();
        assert_eq!(slice("aaab", (m.start, m.end)), "ab");
        assert_eq!(m.start, 2);
        assert_eq!(slice("aaab", m.groups[0].unwrap()), "aa");
    }

    #[test]
    fn lookbehind_and_named_backref_step_budget() {
        // Catastrophic lookbehind body hits the same budget
        // instead of hanging (positive and negative probes).
        let text = format!("{}b", "a".repeat(40));
        let re = Regex::compile(r"(?<=c(a+)+)b", "").unwrap();
        assert!(re.find_from(&text, 0).is_err());
        let re = Regex::compile(r"(?<!c(a+)+)b", "").unwrap();
        assert!(re.find_from(&text, 0).is_err());
        let text = format!("{}c", "a".repeat(40));
        let re = Regex::compile(r"(?<x>a+)+\k<x>$", "").unwrap();
        assert!(re.find_from(&text, 0).is_err());
    }

    #[test]
    fn lookahead_positive_negative_and_zero_width() {
        let m = find(r"(?=\d)\d+", "", "a42").unwrap();
        assert_eq!(slice("a42", (m.start, m.end)), "42");
        assert_eq!(m.start, 1);
        // Zero-width: the asserted text is not consumed.
        let m = find(r"\d(?=px)", "", "12px").unwrap();
        assert_eq!(slice("12px", (m.start, m.end)), "2");
        let m = find(r"\d(?!px)", "", "12em").unwrap();
        assert_eq!(slice("12em", (m.start, m.end)), "1");
        assert!(find(r"(?=a)b", "", "ab").is_none());
        assert_eq!(find(r"(?!a)b", "", "ab").unwrap().start, 1);
        assert_eq!(find(r"(?!a)b", "", "cb").unwrap().start, 1);
        // Anchors, boundaries and empty bodies inside lookahead.
        assert!(find(r"a(?=$)", "", "a").is_some());
        assert!(find(r"a(?=\n)", "", "a\n").is_some());
        assert!(find(r"(?=^a)a", "", "a").is_some());
        let m = find(r"(?=\b\w)", "", " hi").unwrap();
        assert_eq!((m.start, m.end), (1, 1));
        assert!(find(r"(?=)a", "", "a").is_some());
        assert!(find(r"(?!)a", "", "a").is_none());
        // At the very end there is nothing ahead.
        assert!(find(r"a(?=b)", "", "a").is_none());
        assert!(find(r"a(?!b)", "", "a").is_some());
        // Flags apply inside the body.
        assert!(find(r"(?=HELLO)h", "i", "hello").is_some());
        assert_eq!(find(r"(?=^b)b", "m", "a\nb").unwrap().start, 2);
        assert!(find(r"(?=a.b)a.b", "s", "a\nb").is_some());
        assert!(find(r"(?=a.b)a.b", "", "a\nb").is_none());
        // Several lookaheads at one position (password rules).
        let pw = r"^(?=.*\d)(?=.*[A-Z]).{8,}$";
        assert!(find(pw, "", "Abcdefg1").is_some());
        assert!(find(pw, "", "abcdefg1").is_none());
        // Lookahead from a sticky search offset.
        let re = Regex::compile(r"(?=\d)\d", "y").unwrap();
        assert_eq!(re.find_from("a42", 1).unwrap().unwrap().start, 1);
        assert!(re.find_from("a42", 0).unwrap().is_none());
    }

    #[test]
    fn lookahead_captures_persist_negative_reset_and_atomic() {
        // Captures inside a positive lookahead persist, with
        // greedy/lazy and backtracking inside the body resolved
        // before its first success.
        let m = find(r"(?=(a+))a", "", "aaa").unwrap();
        assert_eq!(slice("aaa", (m.start, m.end)), "a");
        assert_eq!(slice("aaa", m.groups[0].unwrap()), "aaa");
        let m = find(r"(?=(a+?))a", "", "aaa").unwrap();
        assert_eq!(slice("aaa", m.groups[0].unwrap()), "a");
        let m = find(r"(?=(a)(b))ab", "", "ab").unwrap();
        assert_eq!(slice("ab", m.groups[0].unwrap()), "a");
        assert_eq!(slice("ab", m.groups[1].unwrap()), "b");
        let m = find(r"(?=(a*)a)a", "", "aaa").unwrap();
        assert_eq!(slice("aaa", m.groups[0].unwrap()), "aa");
        // Thousands-separator shape: capture plus nested
        // negative lookahead.
        let m = find(r"\B(?=(\d{3})+(?!\d))", "", "1234567").unwrap();
        assert_eq!((m.start, m.end), (1, 1));
        assert_eq!(slice("1234567", m.groups[0].unwrap()), "567");
        // Named capture inside lookahead, referenced after it.
        let m = find(r"(?=(?<n>\d+))\k<n>", "", "1212").unwrap();
        assert_eq!(slice("1212", (m.start, m.end)), "1212");
        assert_eq!(named(&m, "1212", "n").as_deref(), Some("1212"));
        // Backreferences into and out of the body.
        let m = find(r"(?=(a+))\1", "", "aaa").unwrap();
        assert_eq!(slice("aaa", (m.start, m.end)), "aaa");
        let m = find(r"(a)(?=\1)", "", "aa").unwrap();
        assert_eq!(slice("aa", (m.start, m.end)), "a");
        assert!(find(r"(?<n>\d)(?=\k<n>)", "", "11").is_some());
        // Assertions are atomic: the body commits to its first
        // success and the rest failing does not backtrack into
        // it (JS: /(?=(a+))a\1/ does not match "aaa", although
        // a shorter capture would let the rest match).
        assert!(find(r"(?=(a+))a\1", "", "aaa").is_none());
        let m = find(r"(?=(a+))ab", "", "aaab").unwrap();
        assert_eq!(m.start, 2);
        assert_eq!(slice("aaab", m.groups[0].unwrap()), "a");
        // Captures inside a negative lookahead never persist,
        // even when the probe captured before failing, and
        // prior captures are untouched. The probe still tries
        // every alternative / backtracks fully before the
        // assertion succeeds.
        let m = find(r"(?!(a))b", "", "xb").unwrap();
        assert_eq!(m.groups, vec![None]);
        let m = find(r"(x)(?!(a))b", "", "xb").unwrap();
        assert_eq!(slice("xb", m.groups[0].unwrap()), "x");
        assert_eq!(m.groups[1], None);
        let m = find(r"(?!(a)b)c", "", "ac").unwrap();
        assert_eq!(slice("ac", (m.start, m.end)), "c");
        assert_eq!(m.groups, vec![None]);
        assert!(find(r"(?!(a|ab)b)a", "", "ab").is_none());
        let m = find(r"(?!(a|ab)c)a", "", "ab").unwrap();
        assert_eq!(m.groups, vec![None]);
        assert!(find(r"^(?!(a+)b)a+b", "", "aaab").is_none());
        let m = find(r"^(?!(a+)c)a+b", "", "aaab").unwrap();
        assert_eq!(m.groups, vec![None]);
        // A branch that fails after a positive lookahead
        // restores captures for the next alternative.
        let m = find(r"(?:(?=(a))b|(a)c)", "", "ac").unwrap();
        assert_eq!(m.groups[0], None);
        assert_eq!(slice("ac", m.groups[1].unwrap()), "a");
        let m = find(r"(?:(?=(a))a(b)|a(c))", "", "ac").unwrap();
        assert_eq!(m.groups, vec![None, None, Some((1, 2))]);
    }

    #[test]
    fn lookahead_nested_and_mixed_with_lookbehind() {
        assert!(find(r"(?=(?=a)a)a", "", "a").is_some());
        assert!(find(r"(?=(?!b)a)a", "", "a").is_some());
        assert!(find(r"(?!(?=a))b", "", "b").is_some());
        assert!(find(r"(?!(?!a))a", "", "a").is_some());
        // Each assertion body evaluates in its own direction,
        // whichever assertion encloses it.
        assert_eq!(find(r"(?=(?<=a)b)b", "", "ab").unwrap().start, 1);
        assert!(find(r"(?<=(?=a)a)b", "", "ab").is_some());
        assert!(find(r"(?<=(?=b)a)b", "", "ab").is_none());
        assert!(find(r"(?<=a(?=b))b", "", "ab").is_some());
        assert!(find(r"(?<!(?=a)a)b", "", "ab").is_none());
        assert!(find(r"(?<!(?=x)a)b", "", "ab").is_some());
        assert!(find(r"(?<=(?!b)a)b", "", "ab").is_some());
        // Captures through nesting: positive persists at every
        // level, a negative probe anywhere discards its own.
        let m = find(r"(?<=(?=(a))a)b", "", "ab").unwrap();
        assert_eq!(slice("ab", m.groups[0].unwrap()), "a");
        let m = find(r"(?=(?<=(a))b)b", "", "ab").unwrap();
        assert_eq!(slice("ab", m.groups[0].unwrap()), "a");
        let m = find(r"(?=(?!(a))b)b", "", "xb").unwrap();
        assert_eq!(m.groups, vec![None]);
        let m = find(r"(?!(?=(a))b)x", "", "xb").unwrap();
        assert_eq!(m.groups, vec![None]);
        let m = find(r"(?=((a)\2))a+", "", "aa").unwrap();
        assert_eq!(slice("aa", m.groups[0].unwrap()), "aa");
        assert_eq!(slice("aa", m.groups[1].unwrap()), "a");
    }

    #[test]
    fn lookahead_quantified_and_repeat_capture_clearing() {
        // Lookahead is a quantifiable assertion in JS (unlike
        // lookbehind, which stays a SyntaxError).
        for pattern in [
            r"(?=a)+a",
            r"(?=a)*a",
            r"(?=a)?a",
            r"(?=a){2}a",
            r"(?=a){0}a",
        ] {
            assert!(find(pattern, "", "a").is_some(), "{pattern}");
        }
        assert!(find(r"(?!b)+a", "", "a").is_some());
        assert!(find(r"(?!a)+b", "", "b").is_some());
        assert!(find(r"(?!a)*a", "", "a").is_some());
        assert!(Regex::compile(r"(?<=a)+b", "").is_err());
        // RepeatMatcher empty check: an optional empty
        // iteration is rejected, so its captures do not land;
        // a required iteration's captures do.
        let m = find(r"(?=(a))+a", "", "a").unwrap();
        assert_eq!(slice("a", m.groups[0].unwrap()), "a");
        assert_eq!(find(r"(?=(a))*a", "", "a").unwrap().groups, vec![None]);
        assert_eq!(find(r"(?=(a))?a", "", "a").unwrap().groups, vec![None]);
        assert_eq!(find(r"(?=(a))??a", "", "a").unwrap().groups, vec![None]);
        assert_eq!(find(r"(?=(a+))*?a", "", "aaa").unwrap().groups, vec![None]);
        let m = find(r"(?=(a)){2}a", "", "a").unwrap();
        assert_eq!(slice("a", m.groups[0].unwrap()), "a");
        assert_eq!(find(r"(?=(a)){0,2}a", "", "a").unwrap().groups, vec![None]);
        let m = find(r"(?=(a)){1,2}a", "", "a").unwrap();
        assert_eq!(slice("a", m.groups[0].unwrap()), "a");
        let m = find(r"(?=(a+))+a", "", "aaa").unwrap();
        assert_eq!(slice("aaa", m.groups[0].unwrap()), "aaa");
        let m = find(r"(?!(a))+b", "", "xb").unwrap();
        assert_eq!(m.groups, vec![None]);
        assert!(find(r"(?!(b))+b", "", "b").is_none());
        // A large required count of empty iterations neither
        // loops nor recurses per iteration.
        assert!(find(r"(?=a){100000}a", "", "a").is_some());
        let m = find(r"(?=(a)){100000}a", "", "a").unwrap();
        assert_eq!(slice("a", m.groups[0].unwrap()), "a");
        // A backreference-containing atom's required empty
        // iterations are exact up to the labeled cap, then
        // error instead of recursing per iteration.
        let m = find(r"(?:(?=(a))(?=\1)){64}a", "", "a").unwrap();
        assert_eq!(slice("a", m.groups[0].unwrap()), "a");
        let re = Regex::compile(r"(?:(?=(a))(?=\1)){100000}a", "").unwrap();
        assert!(re.find_from("a", 0).is_err());
        // Quantified groups containing lookahead, and the
        // per-iteration capture clearing that comes with them:
        // a group set by an earlier iteration does not leak
        // through a later iteration that does not set it.
        let m = find(r"(?:(?=\d)\d)+", "", "123").unwrap();
        assert_eq!(slice("123", (m.start, m.end)), "123");
        let m = find(r"(?:(?!b).)+", "", "aaab").unwrap();
        assert_eq!(slice("aaab", (m.start, m.end)), "aaa");
        assert_eq!(
            find(r"(?:(?=(a))a|b)+", "", "ab").unwrap().groups,
            vec![None]
        );
        let m = find(r"(?:(?=(a))a|b)+", "", "ba").unwrap();
        assert_eq!(slice("ba", m.groups[0].unwrap()), "a");
        assert_eq!(find(r"(?:(a)|b)+", "", "ab").unwrap().groups, vec![None]);
        // Clearing also applies before a backreference in a
        // later iteration reads the group.
        let m = find(r"(?:(a)|b\1)+$", "", "ab").unwrap();
        assert_eq!(slice("ab", (m.start, m.end)), "ab");
        assert_eq!(m.groups, vec![None]);
        // Empty optional iterations of ordinary groups are
        // rejected the same way, restoring prior captures.
        let m = find(r"((a)?)*", "", "a").unwrap();
        assert_eq!(slice("a", m.groups[0].unwrap()), "a");
        assert_eq!(slice("a", m.groups[1].unwrap()), "a");
        let m = find(r"(a?)*", "", "b").unwrap();
        assert_eq!((m.start, m.end), (0, 0));
        assert_eq!(m.groups, vec![None]);
    }

    #[test]
    fn lookahead_step_budget() {
        // Catastrophic lookahead bodies hit the same shared
        // budget instead of hanging; a negative probe must not
        // swallow the budget error as "no match".
        let text = format!("{}b", "a".repeat(40));
        for pattern in [r"(?=(a+)+$)a", r"(?!(a+)+$)a", r"(?=(?=(a+)+$))a"] {
            let re = Regex::compile(pattern, "").unwrap();
            assert!(re.find_from(&text, 0).is_err(), "{pattern}");
        }
    }

    #[test]
    fn empty_match_and_brace_literal() {
        let m = find("a*", "", "bbb").unwrap();
        assert_eq!((m.start, m.end), (0, 0));
        let m = find("a{", "", "a{").unwrap();
        assert_eq!(m.end, 2);
        let re = Regex::compile("", "").unwrap();
        assert_eq!(re.source, "(?:)");
    }

    #[test]
    fn hostile_pattern_nesting_is_a_compile_error_not_a_crash() {
        // Each of these recursed the parser (and would recurse
        // the compiled tree's drop) to the pattern-length cap.
        for pattern in [
            format!("{}a{}", "(?:".repeat(1300), ")".repeat(1300)),
            format!("{}a{}", "(?=".repeat(1000), ")".repeat(1000)),
            format!("{}a{}", "(?:a".repeat(1000), ")".repeat(1000)),
        ] {
            let err = Regex::compile(&pattern, "").expect_err("nesting must be rejected");
            assert!(err.contains("cap"), "{err}");
        }
        // Sane nesting still compiles and matches.
        let ok = format!("{}a{}", "(?:".repeat(40), ")".repeat(40));
        assert_eq!(find(&ok, "", "a").unwrap().end, 1);
    }

    #[test]
    fn long_simple_repeats_and_literals_match_iteratively() {
        // `a+` over a long run recursed once per char in the
        // CPS matcher before the iterative fast path.
        let text = "a".repeat(200_000);
        let m = find("a+", "", &text).unwrap();
        assert_eq!((m.start, m.end), (0, 200_000));
        // Greedy backtracking into the rest of the pattern
        // still finds the right count.
        let text = format!("{}b", "a".repeat(50_000));
        let m = find("a+ab", "", &text).unwrap();
        assert_eq!(m.end, 50_001);
        // Lazy expands one count at a time.
        let m = find("a+?a", "", &text).unwrap();
        assert_eq!(m.end, 2);
        // Classes, bounded counts, literal groups, lookbehind.
        let digits = "7".repeat(100_000);
        assert_eq!(find(r"\d+", "", &digits).unwrap().end, 100_000);
        assert_eq!(find("a{3,5}", "", "aaaaaaa").unwrap().end, 5);
        assert_eq!(find("a{3,5}?", "", "aaaaaaa").unwrap().end, 3);
        let abc = "abc".repeat(30_000);
        assert_eq!(find("(?:abc)+", "", &abc).unwrap().end, 90_000);
        assert_eq!(find("(?<=abc)abc", "", "abcabc").unwrap().start, 3);
        // Long literal pattern is one folded node.
        let literal = "x".repeat(4_000);
        assert_eq!(find(&literal, "", &literal).unwrap().end, 4_000);
        assert_eq!(find("Hello", "i", "say hELLo there").unwrap().start, 4);
    }

    #[test]
    fn long_concat_and_group_repeat_error_instead_of_crashing() {
        // 300 non-foldable atoms (2 live frames each, past
        // the 384-frame cap; pattern stays under the
        // 4096-char compile cap): concatenation recursion is
        // bounded by the live-frame cap, an honest error.
        // (Plain `(?:a)` repeats fold into one literal node
        // and match iteratively instead.)
        let pattern = "(?:a|b)".repeat(300);
        let re = Regex::compile(&pattern, "").unwrap();
        let err = re
            .find_from(&"a".repeat(300), 0)
            .expect_err("frame cap must trip");
        assert!(err.contains("cap"), "{err}");
        // Repetition of a capturing group recurses per
        // iteration; same honest error on a long string.
        let re = Regex::compile("(ab)+", "").unwrap();
        let err = re
            .find_from(&"ab".repeat(50_000), 0)
            .expect_err("frame cap must trip");
        assert!(err.contains("cap"), "{err}");
        // Short versions of both still match.
        assert_eq!(
            find(&"(?:a)".repeat(100), "", &"a".repeat(100))
                .unwrap()
                .end,
            100
        );
        assert_eq!(find("(ab)+", "", &"ab".repeat(100)).unwrap().end, 200);
    }
}
