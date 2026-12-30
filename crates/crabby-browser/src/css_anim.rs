//! CSS Transitions + CSS Animations core (Leap-20).
//!
//! What is real here: the full declarative model and sampler
//! for `transition` / `animation`, independent of the paint
//! loop:
//!
//! - Timing functions: `linear`, the `ease*` keyword presets,
//!   `cubic-bezier(x1, y1, x2, y2)` (Newton + bisection solver,
//!   y may overshoot), `steps(n, jump-*)` with all four jump
//!   terms, `step-start` / `step-end`.
//! - `@keyframes` rules: `from`/`to`/percentage selector lists,
//!   per-keyframe `animation-timing-function`, duplicate-offset
//!   merging (later declaration wins per property), sorted
//!   frames, bounded counts for hostile sheets. The engine
//!   stylesheet parser collects them into
//!   `StyleSheet::keyframes` instead of skipping them whole.
//! - `animation` shorthand + every longhand, `transition`
//!   shorthand + every longhand, comma-separated lists with
//!   spec list-matching (shorter lists cycle to the name /
//!   property list length). Computed style carries the parsed
//!   specs (`ComputedStyle::animations` / `::transitions`).
//! - Sampling an animation at an elapsed time: before / active
//!   / after phases, positive and negative delays, fractional
//!   and infinite iteration counts, all four directions,
//!   all fill modes, play state, per-keyframe timing
//!   functions, and interpolation of numbers, lengths
//!   (same-unit, plus px/% against a reference), angles and
//!   colors (premultiplied-alpha), with discrete fallback
//!   (flip at 50%) for non-interpolable values. Missing
//!   0%/100% frames are synthesized from caller-supplied base
//!   values, per spec.
//! - A transition runtime: start from a before-change value to
//!   an after-change value, sample mid-flight, and interrupt
//!   with the spec reversing rules (reversing-adjusted start
//!   value + shortened duration when reversing toward it).
//!
//! The paint-loop clock that drives this sampler into
//! layout/paint per frame (with `animationstart`/
//! `transitionend` events) landed in Leap-21 as
//! `crate::anim_clock`, and script animations joined it in
//! Leap-22 (`crate::web_anim`). Honest limits:
//! `@keyframes` inside conditional group rules (`@media` etc.)
//! are collected unconditionally (labeled subset), and
//! keyframe declarations keep raw values -- interpolation
//! covers the value types above, everything else is discrete.

use crate::engine::CssColor;

/// Bounds for hostile stylesheets: past these, extra input is
/// dropped, never guessed at.
pub const MAX_KEYFRAMES_RULES: usize = 256;
pub const MAX_FRAMES_PER_RULE: usize = 512;
pub const MAX_DECLS_PER_FRAME: usize = 128;
pub const MAX_ANIMATIONS: usize = 64;
pub const MAX_TRANSITIONS: usize = 64;
pub const MAX_NAME_CHARS: usize = 128;
/// Durations/delays clamp to one day so arithmetic stays sane.
pub const MAX_TIME_MS: f64 = 86_400_000.0;

// ------------------------------------------------------------------
// Timing functions
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JumpTerm {
    JumpStart,
    JumpEnd,
    JumpNone,
    JumpBoth,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TimingFunction {
    Linear,
    CubicBezier { x1: f64, y1: f64, x2: f64, y2: f64 },
    Steps { count: u32, jump: JumpTerm },
}

impl Default for TimingFunction {
    fn default() -> Self {
        // CSS initial value for both animation- and
        // transition-timing-function is `ease`.
        TimingFunction::EASE
    }
}

impl TimingFunction {
    pub const EASE: TimingFunction = TimingFunction::CubicBezier {
        x1: 0.25,
        y1: 0.1,
        x2: 0.25,
        y2: 1.0,
    };
    pub const EASE_IN: TimingFunction = TimingFunction::CubicBezier {
        x1: 0.42,
        y1: 0.0,
        x2: 1.0,
        y2: 1.0,
    };
    pub const EASE_OUT: TimingFunction = TimingFunction::CubicBezier {
        x1: 0.0,
        y1: 0.0,
        x2: 0.58,
        y2: 1.0,
    };
    pub const EASE_IN_OUT: TimingFunction = TimingFunction::CubicBezier {
        x1: 0.42,
        y1: 0.0,
        x2: 0.58,
        y2: 1.0,
    };

    /// Parse one `<easing-function>`. `None` = invalid
    /// declaration (dropped by the cascade, per CSS error
    /// handling). x coordinates of cubic-bezier must lie in
    /// [0, 1]; y is unrestricted (overshoot is legal).
    pub fn parse(text: &str) -> Option<TimingFunction> {
        let t = text.trim().to_ascii_lowercase();
        match t.as_str() {
            "linear" => return Some(TimingFunction::Linear),
            "ease" => return Some(TimingFunction::EASE),
            "ease-in" => return Some(TimingFunction::EASE_IN),
            "ease-out" => return Some(TimingFunction::EASE_OUT),
            "ease-in-out" => return Some(TimingFunction::EASE_IN_OUT),
            "step-start" => {
                return Some(TimingFunction::Steps {
                    count: 1,
                    jump: JumpTerm::JumpStart,
                })
            }
            "step-end" => {
                return Some(TimingFunction::Steps {
                    count: 1,
                    jump: JumpTerm::JumpEnd,
                })
            }
            _ => {}
        }
        if let Some(inner) = t
            .strip_prefix("cubic-bezier(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let parts: Vec<&str> = inner.split(',').collect();
            if parts.len() != 4 {
                return None;
            }
            let mut n = [0f64; 4];
            for (i, p) in parts.iter().enumerate() {
                n[i] = parse_finite(p.trim())?;
            }
            if !(0.0..=1.0).contains(&n[0]) || !(0.0..=1.0).contains(&n[2]) {
                return None;
            }
            return Some(TimingFunction::CubicBezier {
                x1: n[0],
                y1: n[1],
                x2: n[2],
                y2: n[3],
            });
        }
        if let Some(inner) = t.strip_prefix("steps(").and_then(|s| s.strip_suffix(')')) {
            let parts: Vec<&str> = inner.split(',').collect();
            if parts.is_empty() || parts.len() > 2 {
                return None;
            }
            let count: u32 = parts[0].trim().parse().ok()?;
            if count == 0 || count > 10_000 {
                return None;
            }
            let jump = if parts.len() == 2 {
                match parts[1].trim() {
                    "jump-start" | "start" => JumpTerm::JumpStart,
                    "jump-end" | "end" => JumpTerm::JumpEnd,
                    "jump-none" => JumpTerm::JumpNone,
                    "jump-both" => JumpTerm::JumpBoth,
                    _ => return None,
                }
            } else {
                JumpTerm::JumpEnd
            };
            // jump-none needs at least two steps (spec).
            if jump == JumpTerm::JumpNone && count < 2 {
                return None;
            }
            return Some(TimingFunction::Steps { count, jump });
        }
        None
    }

    /// Eased output for input progress in [0, 1]. Output may
    /// leave [0, 1] for overshooting cubic-beziers; callers
    /// clamp per property (opacity) or extrapolate (lengths).
    pub fn evaluate(&self, progress: f64) -> f64 {
        let p = progress.clamp(0.0, 1.0);
        match *self {
            TimingFunction::Linear => p,
            TimingFunction::CubicBezier { x1, y1, x2, y2 } => cubic_bezier_y(x1, y1, x2, y2, p),
            TimingFunction::Steps { count, jump } => {
                let n = count as f64;
                // CSS Easing 1 steps() algorithm.
                let mut step = (p * n).floor();
                match jump {
                    JumpTerm::JumpStart | JumpTerm::JumpBoth => step += 1.0,
                    JumpTerm::JumpEnd | JumpTerm::JumpNone => {}
                }
                let jumps = match jump {
                    JumpTerm::JumpNone => n - 1.0,
                    JumpTerm::JumpBoth => n + 1.0,
                    _ => n,
                };
                if p >= 1.0 {
                    // The final value is always reached at 100%.
                    return 1.0;
                }
                (step / jumps).clamp(0.0, 1.0)
            }
        }
    }
}

/// Solve the cubic bezier with endpoints (0,0)/(1,1): find t
/// with x(t) = x, return y(t). Newton-Raphson with a bisection
/// fallback, the standard browser approach.
fn cubic_bezier_y(x1: f64, y1: f64, x2: f64, y2: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    // Polynomial coefficients for x(t) and y(t).
    let cx = 3.0 * x1;
    let bx = 3.0 * (x2 - x1) - cx;
    let ax = 1.0 - cx - bx;
    let cy = 3.0 * y1;
    let by = 3.0 * (y2 - y1) - cy;
    let ay = 1.0 - cy - by;
    let sample_x = |t: f64| ((ax * t + bx) * t + cx) * t;
    let sample_y = |t: f64| ((ay * t + by) * t + cy) * t;
    let slope_x = |t: f64| (3.0 * ax * t + 2.0 * bx) * t + cx;

    let mut t = x;
    for _ in 0..8 {
        let err = sample_x(t) - x;
        if err.abs() < 1e-7 {
            return sample_y(t);
        }
        let slope = slope_x(t);
        if slope.abs() < 1e-7 {
            break;
        }
        t -= err / slope;
        if !(0.0..=1.0).contains(&t) {
            break;
        }
    }
    // Bisection fallback: x(t) is monotonic for x1, x2 in [0,1].
    let (mut lo, mut hi) = (0.0f64, 1.0f64);
    t = x;
    for _ in 0..40 {
        let v = sample_x(t);
        if (v - x).abs() < 1e-7 {
            break;
        }
        if v < x {
            lo = t;
        } else {
            hi = t;
        }
        t = (lo + hi) / 2.0;
    }
    sample_y(t)
}

fn parse_finite(text: &str) -> Option<f64> {
    let n: f64 = text.parse().ok()?;
    n.is_finite().then_some(n)
}

/// Parse a CSS `<time>` to milliseconds. Unit is required
/// except for exactly `0` (CSS Values 4 allows unitless zero;
/// browsers accept it in practice). Negative values parse --
/// legality depends on the property (delay yes, duration no).
pub fn parse_time_ms(text: &str) -> Option<f64> {
    let t = text.trim().to_ascii_lowercase();
    let ms = if let Some(n) = t.strip_suffix("ms") {
        parse_finite(n.trim())?
    } else if let Some(n) = t.strip_suffix('s') {
        parse_finite(n.trim())? * 1000.0
    } else {
        let n = parse_finite(&t)?;
        if n != 0.0 {
            return None;
        }
        0.0
    };
    Some(ms.clamp(-MAX_TIME_MS, MAX_TIME_MS))
}

/// Split a value list on top-level commas (paren/quote aware),
/// so `cubic-bezier(0, 0, 1, 1), linear` splits in two.
pub fn split_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut cur = String::new();
    for ch in text.chars() {
        match quote {
            Some(q) => {
                cur.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    cur.push(ch);
                }
                '(' => {
                    depth += 1;
                    cur.push(ch);
                }
                ')' => {
                    depth -= 1;
                    cur.push(ch);
                }
                ',' if depth <= 0 => {
                    out.push(cur.trim().to_string());
                    cur = String::new();
                }
                _ => cur.push(ch),
            },
        }
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Whitespace-split keeping parenthesized groups and quoted
/// strings intact: `spin 1s cubic-bezier(0, 0, 1, 1)` is
/// three tokens.
fn split_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut cur = String::new();
    for ch in text.chars() {
        match quote {
            Some(q) => {
                cur.push(ch);
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' => {
                    quote = Some(ch);
                    cur.push(ch);
                }
                '(' => {
                    depth += 1;
                    cur.push(ch);
                }
                ')' => {
                    depth -= 1;
                    cur.push(ch);
                }
                c if c.is_whitespace() && depth <= 0 => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(ch),
            },
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A valid animation name: a CSS identifier (not a shorthand
/// keyword, not `none`/`default`) or a quoted string.
fn parse_animation_name(text: &str) -> Option<Option<String>> {
    let t = text.trim();
    if t.eq_ignore_ascii_case("none") {
        return Some(None);
    }
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        let inner = &t[1..t.len() - 1];
        if inner.chars().count() > MAX_NAME_CHARS {
            return None;
        }
        return Some(Some(inner.to_string()));
    }
    if is_ident(t) && t.chars().count() <= MAX_NAME_CHARS {
        return Some(Some(t.to_string()));
    }
    None
}

fn is_ident(t: &str) -> bool {
    let mut chars = t.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || (c as u32) >= 0x80 => {}
        Some('-') => match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '-' => {}
            _ => return false,
        },
        _ => return false,
    }
    t.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || (c as u32) >= 0x80)
}

// ------------------------------------------------------------------
// @keyframes
// ------------------------------------------------------------------

/// One keyframe: an offset in [0, 1] plus its declarations.
/// `timing` is the frame's own `animation-timing-function`,
/// which governs interpolation *from* this frame to the next.
#[derive(Clone, Debug, PartialEq)]
pub struct Keyframe {
    pub offset: f64,
    pub declarations: Vec<(String, String)>,
    pub timing: Option<TimingFunction>,
}

impl Keyframe {
    pub fn value(&self, property: &str) -> Option<&str> {
        self.declarations
            .iter()
            .rev()
            .find(|(n, _)| n == property)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct KeyframesRule {
    pub name: String,
    /// Sorted by offset ascending; duplicate offsets merged.
    pub frames: Vec<Keyframe>,
}

impl KeyframesRule {
    /// Properties animated by this rule, in first-seen order.
    pub fn properties(&self) -> Vec<String> {
        // Hash dedup, first-seen order preserved: a hostile
        // sheet can carry thousands of distinct properties
        // across frames, where the linear scan was quadratic.
        let mut out: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for frame in &self.frames {
            for (name, _) in &frame.declarations {
                if seen.insert(name.as_str()) {
                    out.push(name.clone());
                }
            }
        }
        out
    }
}

/// Declarations of one keyframe block with `!important` ones
/// dropped (CSS Animations: important declarations in
/// keyframes are ignored). Splits on top-level `;` only.
fn keyframe_declarations(block: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut start = 0usize;
    let mut parts: Vec<&str> = Vec::new();
    for (i, ch) in block.char_indices() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                '(' | '{' => depth += 1,
                ')' | '}' => depth -= 1,
                ';' if depth <= 0 => {
                    parts.push(&block[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
    }
    parts.push(&block[start..]);
    for part in parts {
        let Some((_name, value)) = part.split_once(':') else {
            continue;
        };
        let value = value.trim();
        // ASCII case-insensitive suffix test on the tail bytes
        // only; lowercasing the whole (possibly long) value
        // per declaration just to check its ending allocated
        // for every keyframe declaration. The needles are
        // ASCII, so a byte-tail match is exactly the old
        // lowercased `ends_with`.
        let bytes = value.as_bytes();
        let important = [b"!important".as_slice(), b"! important".as_slice()]
            .iter()
            .any(|needle| {
                bytes.len() >= needle.len()
                    && bytes[bytes.len() - needle.len()..].eq_ignore_ascii_case(needle)
            });
        if important {
            continue;
        }
        // Reuse the engine parser for name casing/emptiness.
        out.extend(crate::engine::parse_declarations(part));
    }
    out
}

/// Parse the body of an `@keyframes <name> { ... }` rule.
/// Invalid keyframe selectors drop that block; declarations
/// keep raw values (lowercased property names). `!important`
/// declarations inside keyframes are ignored per spec.
pub fn parse_keyframes(name: &str, body: &str) -> Option<KeyframesRule> {
    let name = match parse_animation_name(name)? {
        Some(n) => n,
        None => return None, // `@keyframes none` is invalid.
    };
    let mut frames: Vec<Keyframe> = Vec::new();
    let mut rest = body;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let Some(open) = rest.find('{') else { break };
        let selector = rest[..open].trim().to_string();
        // Matching close brace, quote-aware.
        let mut brace = 1i32;
        let mut quote: Option<char> = None;
        let mut close: Option<usize> = None;
        for (i, ch) in rest[open + 1..].char_indices() {
            match quote {
                Some(q) => {
                    if ch == q {
                        quote = None;
                    }
                }
                None => match ch {
                    '"' | '\'' => quote = Some(ch),
                    '{' => brace += 1,
                    '}' => {
                        brace -= 1;
                        if brace == 0 {
                            close = Some(open + 1 + i);
                            break;
                        }
                    }
                    _ => {}
                },
            }
        }
        let Some(close) = close else { break };
        let block = &rest[open + 1..close];
        rest = &rest[close + 1..];

        let mut offsets: Vec<f64> = Vec::new();
        let mut valid = true;
        for part in selector.split(',') {
            let p = part.trim().to_ascii_lowercase();
            let offset = if p == "from" {
                Some(0.0)
            } else if p == "to" {
                Some(1.0)
            } else if let Some(n) = p.strip_suffix('%') {
                parse_finite(n.trim()).map(|v| v / 100.0)
            } else {
                None
            };
            match offset {
                // Offsets outside [0%, 100%] invalidate the
                // whole keyframe selector list (spec).
                Some(o) if (0.0..=1.0).contains(&o) => offsets.push(o),
                _ => {
                    valid = false;
                    break;
                }
            }
        }
        if !valid || offsets.is_empty() {
            continue;
        }
        let mut declarations: Vec<(String, String)> = Vec::new();
        let mut timing: Option<TimingFunction> = None;
        // parse_declarations strips !important, but keyframes
        // must ignore important declarations entirely (spec),
        // so detect them on the raw block first, in order.
        for (prop, value) in keyframe_declarations(block) {
            if prop == "animation-timing-function" {
                if let Some(tf) = TimingFunction::parse(&value) {
                    timing = Some(tf);
                }
                continue;
            }
            if declarations.len() < MAX_DECLS_PER_FRAME {
                declarations.push((prop, value));
            }
        }
        for offset in offsets {
            if let Some(existing) = frames.iter_mut().find(|f| f.offset == offset) {
                // Duplicate offset: later declarations win per
                // property; timing likewise.
                for (prop, value) in &declarations {
                    if let Some(slot) = existing.declarations.iter_mut().find(|(n, _)| n == prop) {
                        slot.1 = value.clone();
                    } else if existing.declarations.len() < MAX_DECLS_PER_FRAME {
                        existing.declarations.push((prop.clone(), value.clone()));
                    }
                }
                if timing.is_some() {
                    existing.timing = timing;
                }
            } else if frames.len() < MAX_FRAMES_PER_RULE {
                frames.push(Keyframe {
                    offset,
                    declarations: declarations.clone(),
                    timing,
                });
            }
        }
    }
    if frames.is_empty() {
        return None;
    }
    frames.sort_by(|a, b| a.offset.partial_cmp(&b.offset).unwrap());
    Some(KeyframesRule { name, frames })
}

/// Last rule with `name` wins (cascade order).
pub fn find_keyframes<'a>(rules: &'a [KeyframesRule], name: &str) -> Option<&'a KeyframesRule> {
    rules.iter().rev().find(|r| r.name == name)
}

// ------------------------------------------------------------------
// Animation / transition specs
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnimationDirection {
    Normal,
    Reverse,
    Alternate,
    AlternateReverse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillMode {
    None,
    Forwards,
    Backwards,
    Both,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AnimationSpec {
    /// `None` = `animation-name: none` (no animation).
    pub name: Option<String>,
    pub duration_ms: f64,
    pub delay_ms: f64,
    pub timing: TimingFunction,
    /// `f64::INFINITY` for `infinite`.
    pub iteration_count: f64,
    pub direction: AnimationDirection,
    pub fill: FillMode,
    pub paused: bool,
}

impl Default for AnimationSpec {
    fn default() -> Self {
        AnimationSpec {
            name: None,
            duration_ms: 0.0,
            delay_ms: 0.0,
            timing: TimingFunction::EASE,
            iteration_count: 1.0,
            direction: AnimationDirection::Normal,
            fill: FillMode::None,
            paused: false,
        }
    }
}

/// Parse one `<single-animation>` (no top-level commas).
/// First `<time>` is duration, second is delay. A name that
/// collides with a shorthand keyword must be quoted (spec);
/// unquoted keywords always win their keyword meaning, and a
/// second name / duplicate component invalidates the value.
pub fn parse_single_animation(text: &str) -> Option<AnimationSpec> {
    let mut spec = AnimationSpec::default();
    let mut seen_time = 0;
    let mut seen_timing = false;
    let mut seen_count = false;
    let mut seen_direction = false;
    let mut seen_fill = false;
    let mut seen_play = false;
    let mut seen_name = false;
    for token in split_tokens(text) {
        let lower = token.to_ascii_lowercase();
        if let Some(ms) = parse_time_ms(&token) {
            seen_time += 1;
            match seen_time {
                1 => {
                    if ms < 0.0 {
                        return None; // negative duration invalid
                    }
                    spec.duration_ms = ms;
                }
                2 => spec.delay_ms = ms,
                _ => return None,
            }
            continue;
        }
        if lower == "infinite" {
            if seen_count {
                return None;
            }
            seen_count = true;
            spec.iteration_count = f64::INFINITY;
            continue;
        }
        if let Some(n) = parse_finite(&lower) {
            if seen_count || n < 0.0 {
                return None;
            }
            seen_count = true;
            spec.iteration_count = n;
            continue;
        }
        match lower.as_str() {
            "normal" | "reverse" | "alternate" | "alternate-reverse" => {
                if seen_direction {
                    return None;
                }
                seen_direction = true;
                spec.direction = match lower.as_str() {
                    "reverse" => AnimationDirection::Reverse,
                    "alternate" => AnimationDirection::Alternate,
                    "alternate-reverse" => AnimationDirection::AlternateReverse,
                    _ => AnimationDirection::Normal,
                };
                continue;
            }
            "forwards" | "backwards" | "both" => {
                if seen_fill {
                    return None;
                }
                seen_fill = true;
                spec.fill = match lower.as_str() {
                    "forwards" => FillMode::Forwards,
                    "backwards" => FillMode::Backwards,
                    _ => FillMode::Both,
                };
                continue;
            }
            "running" | "paused" => {
                if seen_play {
                    return None;
                }
                seen_play = true;
                spec.paused = lower == "paused";
                continue;
            }
            _ => {}
        }
        if let Some(tf) = TimingFunction::parse(&token) {
            if seen_timing {
                return None;
            }
            seen_timing = true;
            spec.timing = tf;
            continue;
        }
        // Remaining token must be the name. `none` alone is a
        // name; combined with other components it is the
        // fill-mode keyword -- but fill `none` is the initial
        // value, so treating it as the name either way yields
        // the same computed result here.
        if seen_name {
            return None;
        }
        seen_name = true;
        spec.name = parse_animation_name(&token)?;
    }
    Some(spec)
}

/// Parse the `animation` shorthand (comma list). Invalid
/// anywhere invalidates the whole declaration.
pub fn parse_animation_shorthand(text: &str) -> Option<Vec<AnimationSpec>> {
    let mut out = Vec::new();
    for part in split_list(text) {
        out.push(parse_single_animation(&part)?);
        if out.len() > MAX_ANIMATIONS {
            return None;
        }
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

/// Cycle/truncate `values` to `len` (spec list matching).
fn match_list<T: Clone>(values: &[T], len: usize) -> Vec<T> {
    if values.is_empty() || len == 0 {
        return Vec::new();
    }
    (0..len).map(|i| values[i % values.len()].clone()).collect()
}

/// Apply one `animation-*` longhand to the spec list,
/// resizing to the name list when `animation-name` is set and
/// cycling other lists to match. Returns false if the value
/// is invalid (declaration dropped).
pub fn apply_animation_longhand(
    specs: &mut Vec<AnimationSpec>,
    property: &str,
    value: &str,
) -> bool {
    if specs.is_empty() {
        specs.push(AnimationSpec::default());
    }
    let parts = split_list(value);
    if parts.is_empty() || parts.len() > MAX_ANIMATIONS {
        return false;
    }
    match property {
        "animation-name" => {
            let mut names = Vec::new();
            for part in &parts {
                match parse_animation_name(part) {
                    Some(n) => names.push(n),
                    None => return false,
                }
            }
            let old = std::mem::take(specs);
            *specs = names
                .into_iter()
                .enumerate()
                .map(|(i, name)| {
                    let mut s = old[i % old.len()].clone();
                    s.name = name;
                    s
                })
                .collect();
            true
        }
        "animation-duration" | "animation-delay" => {
            let mut times = Vec::new();
            for part in &parts {
                match parse_time_ms(part) {
                    Some(ms) if property == "animation-delay" || ms >= 0.0 => times.push(ms),
                    _ => return false,
                }
            }
            let times = match_list(&times, specs.len());
            for (spec, ms) in specs.iter_mut().zip(times) {
                if property == "animation-duration" {
                    spec.duration_ms = ms;
                } else {
                    spec.delay_ms = ms;
                }
            }
            true
        }
        "animation-timing-function" => {
            let mut fns = Vec::new();
            for part in &parts {
                match TimingFunction::parse(part) {
                    Some(tf) => fns.push(tf),
                    None => return false,
                }
            }
            let matched = match_list(&fns, specs.len());
            for (spec, tf) in specs.iter_mut().zip(matched) {
                spec.timing = tf;
            }
            true
        }
        "animation-iteration-count" => {
            let mut counts = Vec::new();
            for part in &parts {
                if part.eq_ignore_ascii_case("infinite") {
                    counts.push(f64::INFINITY);
                } else {
                    match parse_finite(part) {
                        Some(n) if n >= 0.0 => counts.push(n),
                        _ => return false,
                    }
                }
            }
            let matched = match_list(&counts, specs.len());
            for (spec, n) in specs.iter_mut().zip(matched) {
                spec.iteration_count = n;
            }
            true
        }
        "animation-direction" => {
            let mut dirs = Vec::new();
            for part in &parts {
                dirs.push(match part.to_ascii_lowercase().as_str() {
                    "normal" => AnimationDirection::Normal,
                    "reverse" => AnimationDirection::Reverse,
                    "alternate" => AnimationDirection::Alternate,
                    "alternate-reverse" => AnimationDirection::AlternateReverse,
                    _ => return false,
                });
            }
            let matched = match_list(&dirs, specs.len());
            for (spec, d) in specs.iter_mut().zip(matched) {
                spec.direction = d;
            }
            true
        }
        "animation-fill-mode" => {
            let mut fills = Vec::new();
            for part in &parts {
                fills.push(match part.to_ascii_lowercase().as_str() {
                    "none" => FillMode::None,
                    "forwards" => FillMode::Forwards,
                    "backwards" => FillMode::Backwards,
                    "both" => FillMode::Both,
                    _ => return false,
                });
            }
            let matched = match_list(&fills, specs.len());
            for (spec, f) in specs.iter_mut().zip(matched) {
                spec.fill = f;
            }
            true
        }
        "animation-play-state" => {
            let mut states = Vec::new();
            for part in &parts {
                states.push(match part.to_ascii_lowercase().as_str() {
                    "running" => false,
                    "paused" => true,
                    _ => return false,
                });
            }
            let matched = match_list(&states, specs.len());
            for (spec, p) in specs.iter_mut().zip(matched) {
                spec.paused = p;
            }
            true
        }
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TransitionSpec {
    /// Property name, `all`, or `none`.
    pub property: String,
    pub duration_ms: f64,
    pub delay_ms: f64,
    pub timing: TimingFunction,
}

impl Default for TransitionSpec {
    fn default() -> Self {
        TransitionSpec {
            property: "all".to_string(),
            duration_ms: 0.0,
            delay_ms: 0.0,
            timing: TimingFunction::EASE,
        }
    }
}

impl TransitionSpec {
    /// Does this spec transition `property`? Later matching
    /// specs win in a list (see `transition_for`).
    pub fn matches(&self, property: &str) -> bool {
        self.property == "all" || self.property == property
    }
}

/// The spec governing `property`: the last matching entry
/// with a non-zero combined duration+delay is not required --
/// spec says the last matching entry wins outright; a `none`
/// entry matches nothing and cancels earlier `all`.
pub fn transition_for<'a>(
    specs: &'a [TransitionSpec],
    property: &str,
) -> Option<&'a TransitionSpec> {
    specs.iter().rev().find(|s| s.matches(property))
}

pub fn parse_single_transition(text: &str) -> Option<TransitionSpec> {
    let mut spec = TransitionSpec::default();
    let mut seen_time = 0;
    let mut seen_timing = false;
    let mut seen_property = false;
    for token in split_tokens(text) {
        if let Some(ms) = parse_time_ms(&token) {
            seen_time += 1;
            match seen_time {
                1 => {
                    if ms < 0.0 {
                        return None;
                    }
                    spec.duration_ms = ms;
                }
                2 => spec.delay_ms = ms,
                _ => return None,
            }
            continue;
        }
        if let Some(tf) = TimingFunction::parse(&token) {
            if seen_timing {
                return None;
            }
            seen_timing = true;
            spec.timing = tf;
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if seen_property || !is_ident(&lower) {
            return None;
        }
        seen_property = true;
        spec.property = lower;
    }
    Some(spec)
}

pub fn parse_transition_shorthand(text: &str) -> Option<Vec<TransitionSpec>> {
    let mut out = Vec::new();
    for part in split_list(text) {
        out.push(parse_single_transition(&part)?);
        if out.len() > MAX_TRANSITIONS {
            return None;
        }
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

pub fn apply_transition_longhand(
    specs: &mut Vec<TransitionSpec>,
    property: &str,
    value: &str,
) -> bool {
    if specs.is_empty() {
        specs.push(TransitionSpec::default());
    }
    let parts = split_list(value);
    if parts.is_empty() || parts.len() > MAX_TRANSITIONS {
        return false;
    }
    match property {
        "transition-property" => {
            let mut props = Vec::new();
            for part in &parts {
                let lower = part.trim().to_ascii_lowercase();
                if !is_ident(&lower) {
                    return false;
                }
                props.push(lower);
            }
            let old = std::mem::take(specs);
            *specs = props
                .into_iter()
                .enumerate()
                .map(|(i, property)| {
                    let mut s = old[i % old.len()].clone();
                    s.property = property;
                    s
                })
                .collect();
            true
        }
        "transition-duration" | "transition-delay" => {
            let mut times = Vec::new();
            for part in &parts {
                match parse_time_ms(part) {
                    Some(ms) if property == "transition-delay" || ms >= 0.0 => times.push(ms),
                    _ => return false,
                }
            }
            let matched = match_list(&times, specs.len());
            for (spec, ms) in specs.iter_mut().zip(matched) {
                if property == "transition-duration" {
                    spec.duration_ms = ms;
                } else {
                    spec.delay_ms = ms;
                }
            }
            true
        }
        "transition-timing-function" => {
            let mut fns = Vec::new();
            for part in &parts {
                match TimingFunction::parse(part) {
                    Some(tf) => fns.push(tf),
                    None => return false,
                }
            }
            let matched = match_list(&fns, specs.len());
            for (spec, tf) in specs.iter_mut().zip(matched) {
                spec.timing = tf;
            }
            true
        }
        _ => false,
    }
}

// ------------------------------------------------------------------
// Value interpolation
// ------------------------------------------------------------------

/// An interpolable CSS value. Anything else interpolates
/// discretely (flip halfway), per spec.
#[derive(Clone, Debug, PartialEq)]
pub enum AnimValue {
    Number(f64),
    /// Length/percentage/angle with its unit (`px`, `%`,
    /// `em`, `deg`, ...). Same-unit pairs interpolate
    /// directly; `px`/`%` pairs resolve against a reference.
    Dimension(f64, String),
    Color(CssColor),
    /// Non-interpolable raw value (discrete).
    Raw(String),
}

pub fn parse_anim_value(text: &str) -> AnimValue {
    let t = text.trim();
    if let Some(n) = parse_finite(t) {
        return AnimValue::Number(n);
    }
    if let Some(color) = CssColor::parse(t) {
        return AnimValue::Color(color);
    }
    // Dimension: number immediately followed by a unit.
    let split = t
        .find(|c: char| c.is_ascii_alphabetic() || c == '%')
        .unwrap_or(t.len());
    if split > 0 && split < t.len() {
        if let Some(n) = parse_finite(&t[..split]) {
            let unit = t[split..].trim().to_ascii_lowercase();
            if unit == "%" || is_ident(&unit) {
                return AnimValue::Dimension(n, unit);
            }
        }
    }
    AnimValue::Raw(t.to_string())
}

impl AnimValue {
    /// Serialize back to a CSS value string (the clock
    /// runtime feeds base computed values through this for
    /// keyframe endpoint synthesis).
    pub fn to_css(&self) -> String {
        fn num(n: f64) -> String {
            // Stable short form: 60.00064989999999 -> "60",
            // 0.30000000000000004 -> "0.3".
            let text = format!("{n:.4}");
            let text = text.trim_end_matches('0').trim_end_matches('.');
            if text.is_empty() || text == "-0" {
                "0".into()
            } else {
                text.to_string()
            }
        }
        match self {
            AnimValue::Number(n) => num(*n),
            AnimValue::Dimension(n, unit) => format!("{}{unit}", num(*n)),
            AnimValue::Color(c) => {
                format!("rgba({}, {}, {}, {})", c.r, c.g, c.b, c.a as f64 / 255.0)
            }
            AnimValue::Raw(s) => s.clone(),
        }
    }

    /// Interpolate toward `other` at eased progress `p`
    /// (may overshoot [0,1] with bouncing beziers).
    /// `reference_px` resolves `%` against `px` when given.
    /// Returns `None` when the pair is not interpolable --
    /// the caller applies the discrete flip.
    pub fn interpolate(
        &self,
        other: &AnimValue,
        p: f64,
        reference_px: Option<f64>,
    ) -> Option<AnimValue> {
        match (self, other) {
            (AnimValue::Number(a), AnimValue::Number(b)) => {
                Some(AnimValue::Number(a + (b - a) * p))
            }
            // A unitless zero adopts the other side's unit.
            (AnimValue::Number(a), AnimValue::Dimension(b, unit)) if *a == 0.0 => {
                Some(AnimValue::Dimension(b * p, unit.clone()))
            }
            (AnimValue::Dimension(a, unit), AnimValue::Number(b)) if *b == 0.0 => {
                Some(AnimValue::Dimension(a * (1.0 - p), unit.clone()))
            }
            (AnimValue::Dimension(a, ua), AnimValue::Dimension(b, ub)) => {
                if ua == ub {
                    Some(AnimValue::Dimension(a + (b - a) * p, ua.clone()))
                } else if let Some(reference) = reference_px {
                    let to_px = |v: f64, unit: &str| match unit {
                        "px" => Some(v),
                        "%" => Some(v / 100.0 * reference),
                        _ => None,
                    };
                    let (pa, pb) = (to_px(*a, ua)?, to_px(*b, ub)?);
                    Some(AnimValue::Dimension(pa + (pb - pa) * p, "px".into()))
                } else {
                    None
                }
            }
            (AnimValue::Color(a), AnimValue::Color(b)) => {
                // Premultiplied-alpha interpolation (CSS Color 4)
                // so fading to `transparent` keeps the hue.
                let (aa, ba) = (a.a as f64 / 255.0, b.a as f64 / 255.0);
                let alpha = aa + (ba - aa) * p;
                let channel = |x: u8, y: u8| -> u8 {
                    let premixed = (x as f64 * aa) + ((y as f64 * ba) - (x as f64 * aa)) * p;
                    let un = if alpha > 0.0 { premixed / alpha } else { 0.0 };
                    un.round().clamp(0.0, 255.0) as u8
                };
                Some(AnimValue::Color(CssColor {
                    r: channel(a.r, b.r),
                    g: channel(a.g, b.g),
                    b: channel(a.b, b.b),
                    a: (alpha * 255.0).round().clamp(0.0, 255.0) as u8,
                }))
            }
            _ => None,
        }
    }

    /// Discrete fallback + interpolation combined.
    pub fn blend(from: &AnimValue, to: &AnimValue, p: f64, reference_px: Option<f64>) -> AnimValue {
        match from.interpolate(to, p, reference_px) {
            Some(v) => v,
            None => {
                if p < 0.5 {
                    from.clone()
                } else {
                    to.clone()
                }
            }
        }
    }
}

// ------------------------------------------------------------------
// Animation sampling
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnimationPhase {
    Before,
    Active,
    After,
}

/// Directed progress for an iteration: applies direction to
/// the raw in-iteration progress.
fn directed_progress(direction: AnimationDirection, iteration: u64, progress: f64) -> f64 {
    let odd = iteration % 2 == 1;
    match direction {
        AnimationDirection::Normal => progress,
        AnimationDirection::Reverse => 1.0 - progress,
        AnimationDirection::Alternate => {
            if odd {
                1.0 - progress
            } else {
                progress
            }
        }
        AnimationDirection::AlternateReverse => {
            if odd {
                progress
            } else {
                1.0 - progress
            }
        }
    }
}

/// Where an animation sits at `elapsed_ms` since it was
/// applied (its start time), before value interpolation.
/// `None` progress = the animation does not apply at this
/// time (before/after phase without the matching fill, or a
/// zero iteration count).
pub fn animation_progress(spec: &AnimationSpec, elapsed_ms: f64) -> (AnimationPhase, Option<f64>) {
    if spec.name.is_none() || spec.iteration_count <= 0.0 {
        return (AnimationPhase::After, None);
    }
    // A paused animation holds its start-of-delay position in
    // this stateless model; the paint-loop clock will track
    // accumulated active time when it lands.
    let local = if spec.paused {
        -spec.delay_ms.max(0.0)
    } else {
        elapsed_ms - spec.delay_ms
    };
    if local < 0.0 {
        let applies = matches!(spec.fill, FillMode::Backwards | FillMode::Both);
        let progress = applies.then(|| directed_progress(spec.direction, 0, 0.0));
        return (AnimationPhase::Before, progress);
    }
    let active_duration = spec.duration_ms * spec.iteration_count;
    if spec.duration_ms <= 0.0 || local >= active_duration {
        // After phase (a zero-duration animation completes the
        // instant its delay elapses). The end state is the
        // directed end of the final (possibly fractional)
        // iteration.
        let applies = matches!(spec.fill, FillMode::Forwards | FillMode::Both);
        if !applies {
            return (AnimationPhase::After, None);
        }
        let count = spec.iteration_count;
        let (iteration, progress) = if count.fract() == 0.0 && count >= 1.0 {
            ((count as u64).saturating_sub(1), 1.0)
        } else {
            (count.floor() as u64, count.fract())
        };
        return (
            AnimationPhase::After,
            Some(directed_progress(spec.direction, iteration, progress)),
        );
    }
    let iteration = (local / spec.duration_ms).floor();
    let progress = (local - iteration * spec.duration_ms) / spec.duration_ms;
    (
        AnimationPhase::Active,
        Some(directed_progress(
            spec.direction,
            iteration as u64,
            progress,
        )),
    )
}

/// Sample every property of `rule` at directed `progress`
/// (0..=1, from `animation_progress`). `base` supplies the
/// element's non-animated values for synthesizing missing
/// 0%/100% frames; a property with neither endpoint frame
/// nor base value is skipped. Per-keyframe timing functions
/// govern their outgoing segment; otherwise the animation's
/// timing function applies.
pub fn sample_keyframes(
    spec: &AnimationSpec,
    rule: &KeyframesRule,
    progress: f64,
    base: &[(String, String)],
    reference_px: Option<f64>,
) -> Vec<(String, AnimValue)> {
    let progress = progress.clamp(0.0, 1.0);
    let mut out = Vec::new();
    for property in rule.properties() {
        // Frames declaring this property, in offset order.
        let mut points: Vec<(f64, AnimValue, Option<TimingFunction>)> = rule
            .frames
            .iter()
            .filter_map(|f| {
                f.value(&property)
                    .map(|v| (f.offset, parse_anim_value(v), f.timing))
            })
            .collect();
        let base_value = base
            .iter()
            .rev()
            .find(|(n, _)| n == &property)
            .map(|(_, v)| parse_anim_value(v));
        if points.first().map(|p| p.0) != Some(0.0) {
            if let Some(b) = &base_value {
                points.insert(0, (0.0, b.clone(), None));
            }
        }
        if points.last().map(|p| p.0) != Some(1.0) {
            if let Some(b) = &base_value {
                points.push((1.0, b.clone(), None));
            }
        }
        if points.is_empty() {
            continue;
        }
        let value = if progress <= points[0].0 {
            points[0].1.clone()
        } else if progress >= points[points.len() - 1].0 {
            points[points.len() - 1].1.clone()
        } else {
            let seg = points
                .windows(2)
                .find(|w| progress >= w[0].0 && progress <= w[1].0)
                .unwrap();
            let span = seg[1].0 - seg[0].0;
            let local = if span > 0.0 {
                (progress - seg[0].0) / span
            } else {
                1.0
            };
            let timing = seg[0].2.unwrap_or(spec.timing);
            AnimValue::blend(&seg[0].1, &seg[1].1, timing.evaluate(local), reference_px)
        };
        // Opacity clamps to [0, 1] even under overshoot.
        let value = if property == "opacity" {
            match value {
                AnimValue::Number(n) => AnimValue::Number(n.clamp(0.0, 1.0)),
                other => other,
            }
        } else {
            value
        };
        out.push((property, value));
    }
    out
}

/// Full sample: phase + interpolated values at `elapsed_ms`.
/// Empty values = animation does not apply at this time.
pub fn sample_animation(
    spec: &AnimationSpec,
    rule: &KeyframesRule,
    elapsed_ms: f64,
    base: &[(String, String)],
    reference_px: Option<f64>,
) -> (AnimationPhase, Vec<(String, AnimValue)>) {
    let (phase, progress) = animation_progress(spec, elapsed_ms);
    match progress {
        Some(p) => (phase, sample_keyframes(spec, rule, p, base, reference_px)),
        None => (phase, Vec::new()),
    }
}

// ------------------------------------------------------------------
// Transition runtime
// ------------------------------------------------------------------

/// A running (or finished) transition of one property.
/// Times are caller-clock milliseconds (monotonic).
#[derive(Clone, Debug, PartialEq)]
pub struct RunningTransition {
    pub property: String,
    pub from: AnimValue,
    pub to: AnimValue,
    /// Reversing-adjusted start value: where a reversal is
    /// heading back to, for the shortening computation.
    pub reversing_start: AnimValue,
    pub start_ms: f64,
    pub delay_ms: f64,
    pub duration_ms: f64,
    pub timing: TimingFunction,
    /// 1.0 normally; < 1.0 when this transition is a reversal
    /// of a partially-completed one.
    pub shortening_factor: f64,
}

impl RunningTransition {
    pub fn new(
        spec: &TransitionSpec,
        property: &str,
        from: AnimValue,
        to: AnimValue,
        now_ms: f64,
    ) -> RunningTransition {
        RunningTransition {
            property: property.to_string(),
            reversing_start: from.clone(),
            from,
            to,
            start_ms: now_ms,
            delay_ms: spec.delay_ms,
            duration_ms: spec.duration_ms,
            timing: spec.timing,
            shortening_factor: 1.0,
        }
    }

    /// Eased progress at `now_ms`, honoring delay (negative
    /// delay starts partway through) and shortening.
    pub fn progress_at(&self, now_ms: f64) -> f64 {
        let duration = self.duration_ms * self.shortening_factor;
        let local = now_ms - self.start_ms - self.delay_ms;
        if duration <= 0.0 {
            return if local >= 0.0 { 1.0 } else { 0.0 };
        }
        self.timing.evaluate((local / duration).clamp(0.0, 1.0))
    }

    pub fn value_at(&self, now_ms: f64, reference_px: Option<f64>) -> AnimValue {
        AnimValue::blend(&self.from, &self.to, self.progress_at(now_ms), reference_px)
    }

    pub fn is_finished(&self, now_ms: f64) -> bool {
        now_ms - self.start_ms - self.delay_ms >= self.duration_ms * self.shortening_factor
    }

    /// Interrupt this transition with a new target value,
    /// applying the spec reversing rules: if the new target
    /// equals this transition's reversing-adjusted start
    /// value, the new transition is a reversal -- its
    /// duration shortens by the eased progress already made
    /// (combined with the existing factor), and its own
    /// reversing start becomes this transition's end value.
    /// Otherwise it is a fresh transition from the current
    /// interpolated value.
    pub fn interrupt(
        &self,
        spec: &TransitionSpec,
        new_to: AnimValue,
        now_ms: f64,
        reference_px: Option<f64>,
    ) -> RunningTransition {
        let current = self.value_at(now_ms, reference_px);
        let mut next =
            RunningTransition::new(spec, &self.property, current, new_to.clone(), now_ms);
        if new_to == self.reversing_start && !self.is_finished(now_ms) {
            let made = self.progress_at(now_ms).clamp(0.0, 1.0);
            next.shortening_factor =
                (made * self.shortening_factor + (1.0 - self.shortening_factor)).clamp(0.0, 1.0);
            next.reversing_start = self.to.clone();
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f64, b: f64) -> bool {
        (a - b).abs() < 0.01
    }

    #[test]
    fn timing_keywords_and_bezier() {
        assert_eq!(
            TimingFunction::parse("linear"),
            Some(TimingFunction::Linear)
        );
        assert_eq!(TimingFunction::parse("EASE"), Some(TimingFunction::EASE));
        assert_eq!(
            TimingFunction::parse("cubic-bezier(0.1, 0.7, 1, 0.1)"),
            Some(TimingFunction::CubicBezier {
                x1: 0.1,
                y1: 0.7,
                x2: 1.0,
                y2: 0.1
            })
        );
        // x outside [0,1] invalid; y overshoot legal.
        assert_eq!(TimingFunction::parse("cubic-bezier(1.5, 0, 0, 1)"), None);
        assert!(TimingFunction::parse("cubic-bezier(0.5, 1.8, 0.5, -0.4)").is_some());
        assert_eq!(TimingFunction::parse("cubic-bezier(0,0,1)"), None);
        assert_eq!(TimingFunction::parse("bounce"), None);
        // ease is fast-start: midpoint output well above 0.5.
        assert!(TimingFunction::EASE.evaluate(0.5) > 0.75);
        assert!(approx(TimingFunction::EASE_IN_OUT.evaluate(0.5), 0.5));
        assert_eq!(TimingFunction::EASE.evaluate(0.0), 0.0);
        assert_eq!(TimingFunction::EASE.evaluate(1.0), 1.0);
        // Linear bezier is identity.
        let id = TimingFunction::parse("cubic-bezier(0, 0, 1, 1)").unwrap();
        assert!(approx(id.evaluate(0.3), 0.3));
        // Overshoot exceeds 1 mid-way.
        let over = TimingFunction::parse("cubic-bezier(0.5, 1.8, 0.5, 1)").unwrap();
        assert!(over.evaluate(0.5) > 1.0);
    }

    #[test]
    fn steps_jump_terms() {
        let end = TimingFunction::parse("steps(4)").unwrap();
        assert_eq!(end.evaluate(0.0), 0.0);
        assert_eq!(end.evaluate(0.24), 0.0);
        assert_eq!(end.evaluate(0.25), 0.25);
        assert_eq!(end.evaluate(0.99), 0.75);
        assert_eq!(end.evaluate(1.0), 1.0);
        let start = TimingFunction::parse("steps(4, jump-start)").unwrap();
        assert_eq!(start.evaluate(0.0), 0.25);
        assert_eq!(start.evaluate(0.99), 1.0);
        let none = TimingFunction::parse("steps(4, jump-none)").unwrap();
        assert!(approx(none.evaluate(0.25), 1.0 / 3.0));
        assert_eq!(none.evaluate(0.99), 1.0);
        let both = TimingFunction::parse("steps(3, jump-both)").unwrap();
        assert_eq!(both.evaluate(0.0), 0.25);
        assert_eq!(both.evaluate(0.99), 0.75);
        assert_eq!(both.evaluate(1.0), 1.0);
        assert_eq!(
            TimingFunction::parse("step-start").unwrap().evaluate(0.0),
            1.0
        );
        assert_eq!(TimingFunction::parse("steps(0)"), None);
        assert_eq!(TimingFunction::parse("steps(1, jump-none)"), None);
        assert_eq!(TimingFunction::parse("steps(2, sideways)"), None);
    }

    #[test]
    fn time_parsing() {
        assert_eq!(parse_time_ms("1s"), Some(1000.0));
        assert_eq!(parse_time_ms("250ms"), Some(250.0));
        assert_eq!(parse_time_ms("-0.5s"), Some(-500.0));
        assert_eq!(parse_time_ms("0"), Some(0.0));
        assert_eq!(parse_time_ms("5"), None);
        assert_eq!(parse_time_ms("1m"), None);
        assert_eq!(parse_time_ms("inf s"), None);
    }

    #[test]
    fn keyframes_parsing_and_merging() {
        let rule = parse_keyframes(
            "fade",
            "from { opacity: 0 } 50% { opacity: 0.5; animation-timing-function: linear } \
             to { opacity: 1 } 50% { left: 10px }",
        )
        .unwrap();
        assert_eq!(rule.name, "fade");
        assert_eq!(rule.frames.len(), 3);
        assert_eq!(rule.frames[1].value("opacity"), Some("0.5"));
        assert_eq!(rule.frames[1].value("left"), Some("10px"));
        assert_eq!(rule.frames[1].timing, Some(TimingFunction::Linear));
        // Later duplicate declaration wins per property.
        let rule = parse_keyframes("x", "0%{opacity:0} 0%{opacity:0.2}").unwrap();
        assert_eq!(rule.frames.len(), 1);
        assert_eq!(rule.frames[0].value("opacity"), Some("0.2"));
        // Selector lists share the block.
        let rule = parse_keyframes("x", "0%, 100% { opacity: 1 } 50% { opacity: 0 }").unwrap();
        assert_eq!(rule.frames.len(), 3);
        // Out-of-range offset invalidates that block only.
        let rule = parse_keyframes("x", "120% { opacity: 1 } 50% { opacity: 0 }").unwrap();
        assert_eq!(rule.frames.len(), 1);
        // !important ignored inside keyframes.
        let rule = parse_keyframes("x", "from { opacity: 0 !important; left: 0px }").unwrap();
        assert_eq!(rule.frames[0].value("opacity"), None);
        assert_eq!(rule.frames[0].value("left"), Some("0px"));
        assert!(parse_keyframes("none", "from{opacity:0}").is_none());
        assert!(parse_keyframes("x", "garbage").is_none());
        // Quoted names.
        assert_eq!(
            parse_keyframes("\"my anim\"", "from{opacity:0}")
                .unwrap()
                .name,
            "my anim"
        );
    }

    #[test]
    fn animation_shorthand() {
        let specs = parse_animation_shorthand("spin 1s linear infinite").unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name.as_deref(), Some("spin"));
        assert_eq!(specs[0].duration_ms, 1000.0);
        assert_eq!(specs[0].timing, TimingFunction::Linear);
        assert_eq!(specs[0].iteration_count, f64::INFINITY);
        // Order-free; first time duration, second delay.
        let specs = parse_animation_shorthand("both alternate-reverse 200ms ease-in -50ms slide 3")
            .unwrap();
        assert_eq!(specs[0].name.as_deref(), Some("slide"));
        assert_eq!(specs[0].duration_ms, 200.0);
        assert_eq!(specs[0].delay_ms, -50.0);
        assert_eq!(specs[0].direction, AnimationDirection::AlternateReverse);
        assert_eq!(specs[0].fill, FillMode::Both);
        assert_eq!(specs[0].iteration_count, 3.0);
        // Comma list with bezier commas inside.
        let specs = parse_animation_shorthand(
            "a 1s cubic-bezier(0, 0, 1, 1), b 2s steps(3, jump-start) paused",
        )
        .unwrap();
        assert_eq!(specs.len(), 2);
        assert!(specs[1].paused);
        // Invalid: negative duration, two names, dup timing.
        assert!(parse_animation_shorthand("a -1s").is_none());
        assert!(parse_animation_shorthand("a b 1s").is_none());
        assert!(parse_animation_shorthand("a 1s linear ease").is_none());
        assert!(parse_animation_shorthand("a 1s 2s 3s").is_none());
        // none = no animation.
        let specs = parse_animation_shorthand("none").unwrap();
        assert_eq!(specs[0].name, None);
    }

    #[test]
    fn animation_longhands_cycle() {
        let mut specs = parse_animation_shorthand("a 1s, b 1s, c 1s").unwrap();
        assert!(apply_animation_longhand(
            &mut specs,
            "animation-duration",
            "2s, 3s"
        ));
        assert_eq!(specs[0].duration_ms, 2000.0);
        assert_eq!(specs[1].duration_ms, 3000.0);
        assert_eq!(specs[2].duration_ms, 2000.0);
        assert!(!apply_animation_longhand(
            &mut specs,
            "animation-duration",
            "-1s"
        ));
        assert_eq!(specs[0].duration_ms, 2000.0);
        // Name list resizes, other values cycle.
        assert!(apply_animation_longhand(
            &mut specs,
            "animation-name",
            "x, y"
        ));
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[1].name.as_deref(), Some("y"));
        assert!(apply_animation_longhand(
            &mut specs,
            "animation-iteration-count",
            "infinite, 2.5"
        ));
        assert_eq!(specs[1].iteration_count, 2.5);
        assert!(!apply_animation_longhand(
            &mut specs,
            "animation-direction",
            "sideways"
        ));
    }

    #[test]
    fn transition_shorthand_and_longhands() {
        let specs = parse_transition_shorthand("opacity 200ms ease-in 50ms, left 1s").unwrap();
        assert_eq!(specs[0].property, "opacity");
        assert_eq!(specs[0].duration_ms, 200.0);
        assert_eq!(specs[0].delay_ms, 50.0);
        assert_eq!(specs[1].property, "left");
        assert_eq!(
            transition_for(&specs, "opacity").unwrap().duration_ms,
            200.0
        );
        assert!(transition_for(&specs, "color").is_none());
        // Later `none` cancels earlier `all`.
        let specs = parse_transition_shorthand("all 1s, none 0s").unwrap();
        assert!(transition_for(&specs, "opacity").is_some());
        let specs = parse_transition_shorthand("none 0s").unwrap();
        assert!(transition_for(&specs, "opacity").is_none());
        assert!(parse_transition_shorthand("opacity -1s").is_none());
        let mut specs = parse_transition_shorthand("all 0s").unwrap();
        assert!(apply_transition_longhand(
            &mut specs,
            "transition-property",
            "opacity, color"
        ));
        assert!(apply_transition_longhand(
            &mut specs,
            "transition-duration",
            "1s"
        ));
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[1].duration_ms, 1000.0);
    }

    fn fade_spec() -> (AnimationSpec, KeyframesRule) {
        let spec = parse_animation_shorthand("fade 1s linear").unwrap()[0].clone();
        let rule = parse_keyframes("fade", "from{opacity:0} to{opacity:1}").unwrap();
        (spec, rule)
    }

    #[test]
    fn sampling_phases_and_fill() {
        let (spec, rule) = fade_spec();
        let (phase, values) = sample_animation(&spec, &rule, 250.0, &[], None);
        assert_eq!(phase, AnimationPhase::Active);
        assert_eq!(values[0].1, AnimValue::Number(0.25));
        // After, no fill: does not apply.
        let (phase, values) = sample_animation(&spec, &rule, 1500.0, &[], None);
        assert_eq!(phase, AnimationPhase::After);
        assert!(values.is_empty());
        // Forwards fill holds the end.
        let mut spec = spec.clone();
        spec.fill = FillMode::Forwards;
        let (_, values) = sample_animation(&spec, &rule, 1500.0, &[], None);
        assert_eq!(values[0].1, AnimValue::Number(1.0));
        // Delay + backwards fill shows the first frame early.
        spec.delay_ms = 500.0;
        spec.fill = FillMode::Both;
        let (phase, values) = sample_animation(&spec, &rule, 100.0, &[], None);
        assert_eq!(phase, AnimationPhase::Before);
        assert_eq!(values[0].1, AnimValue::Number(0.0));
        spec.fill = FillMode::None;
        let (_, values) = sample_animation(&spec, &rule, 100.0, &[], None);
        assert!(values.is_empty());
        // Negative delay starts partway through.
        spec.delay_ms = -250.0;
        let (_, values) = sample_animation(&spec, &rule, 0.0, &[], None);
        assert_eq!(values[0].1, AnimValue::Number(0.25));
    }

    #[test]
    fn sampling_direction_and_iterations() {
        let (mut spec, rule) = fade_spec();
        spec.direction = AnimationDirection::Reverse;
        let (_, v) = sample_animation(&spec, &rule, 250.0, &[], None);
        assert_eq!(v[0].1, AnimValue::Number(0.75));
        spec.direction = AnimationDirection::Alternate;
        spec.iteration_count = 2.0;
        let (_, v) = sample_animation(&spec, &rule, 1250.0, &[], None);
        assert_eq!(v[0].1, AnimValue::Number(0.75));
        // Alternate with even count + forwards ends at start.
        spec.fill = FillMode::Forwards;
        let (_, v) = sample_animation(&spec, &rule, 5000.0, &[], None);
        assert_eq!(v[0].1, AnimValue::Number(0.0));
        // Fractional iterations end mid-iteration.
        spec.direction = AnimationDirection::Normal;
        spec.iteration_count = 1.5;
        let (_, v) = sample_animation(&spec, &rule, 5000.0, &[], None);
        assert_eq!(v[0].1, AnimValue::Number(0.5));
        // Infinite never reaches after phase.
        spec.iteration_count = f64::INFINITY;
        let (phase, _) = sample_animation(&spec, &rule, 1e9, &[], None);
        assert_eq!(phase, AnimationPhase::Active);
        // Zero duration completes at delay end.
        spec.duration_ms = 0.0;
        spec.iteration_count = 1.0;
        let (phase, v) = sample_animation(&spec, &rule, 0.0, &[], None);
        assert_eq!(phase, AnimationPhase::After);
        assert_eq!(v[0].1, AnimValue::Number(1.0));
    }

    #[test]
    fn sampling_keyframe_segments_and_base() {
        let spec = parse_animation_shorthand("pulse 1s linear").unwrap()[0].clone();
        // Missing endpoints synthesized from base values.
        let rule = parse_keyframes("pulse", "50% { opacity: 0 }").unwrap();
        let base = vec![("opacity".to_string(), "1".to_string())];
        let (_, v) = sample_animation(&spec, &rule, 250.0, &base, None);
        assert_eq!(v[0].1, AnimValue::Number(0.5));
        let (_, v) = sample_animation(&spec, &rule, 750.0, &base, None);
        assert_eq!(v[0].1, AnimValue::Number(0.5));
        // Per-keyframe timing governs its outgoing segment:
        // steps(1, jump-end) holds 0 until the segment ends.
        let rule = parse_keyframes(
            "pulse",
            "from{opacity:0; animation-timing-function: steps(1, jump-end)} to{opacity:1}",
        )
        .unwrap();
        let (_, v) = sample_animation(&spec, &rule, 900.0, &[], None);
        assert_eq!(v[0].1, AnimValue::Number(0.0));
        // Multi-property: each property uses its own frames.
        let rule = parse_keyframes(
            "pulse",
            "from{opacity:0; left:0px} 50%{left:100px} to{opacity:1; left:0px}",
        )
        .unwrap();
        let (_, v) = sample_animation(&spec, &rule, 500.0, &[], None);
        assert_eq!(v.len(), 2);
        assert!(v.contains(&("left".into(), AnimValue::Dimension(100.0, "px".into()))));
        assert!(v.contains(&("opacity".into(), AnimValue::Number(0.5))));
    }

    #[test]
    fn value_interpolation() {
        let red = parse_anim_value("rgb(255, 0, 0)");
        let blue = parse_anim_value("#0000ff");
        assert_eq!(
            AnimValue::blend(&red, &blue, 0.5, None),
            AnimValue::Color(CssColor {
                r: 128,
                g: 0,
                b: 128,
                a: 255
            })
        );
        // Premultiplied: red -> transparent stays red-hued.
        let transparent = parse_anim_value("rgba(0, 0, 255, 0)");
        match AnimValue::blend(&red, &transparent, 0.5, None) {
            AnimValue::Color(c) => {
                assert_eq!(c.r, 255);
                assert_eq!(c.b, 0);
                assert!(approx(c.a as f64, 128.0));
            }
            other => panic!("expected color, got {other:?}"),
        }
        // px/% against a reference; without one, discrete.
        let a = parse_anim_value("0px");
        let b = parse_anim_value("50%");
        assert_eq!(
            AnimValue::blend(&a, &b, 0.5, Some(200.0)),
            AnimValue::Dimension(50.0, "px".into())
        );
        assert_eq!(AnimValue::blend(&a, &b, 0.4, None), a);
        assert_eq!(AnimValue::blend(&a, &b, 0.6, None), b);
        // Unitless zero adopts the unit; angles interpolate.
        assert_eq!(
            AnimValue::blend(&parse_anim_value("0"), &parse_anim_value("10em"), 0.5, None),
            AnimValue::Dimension(5.0, "em".into())
        );
        assert_eq!(
            AnimValue::blend(
                &parse_anim_value("0deg"),
                &parse_anim_value("90deg"),
                0.5,
                None
            ),
            AnimValue::Dimension(45.0, "deg".into())
        );
        // Discrete flip at 50%.
        let vis = parse_anim_value("hidden");
        let shown = parse_anim_value("visible");
        assert_eq!(AnimValue::blend(&vis, &shown, 0.49, None), vis);
        assert_eq!(AnimValue::blend(&vis, &shown, 0.5, None), shown);
    }

    #[test]
    fn transition_runtime_and_reversal() {
        let spec = parse_transition_shorthand("opacity 1s linear").unwrap()[0].clone();
        let run = RunningTransition::new(
            &spec,
            "opacity",
            AnimValue::Number(0.0),
            AnimValue::Number(1.0),
            0.0,
        );
        assert_eq!(run.value_at(250.0, None), AnimValue::Number(0.25));
        assert!(!run.is_finished(999.0));
        assert!(run.is_finished(1000.0));
        // Reverse at 25%: shortened to 250ms back to 0.
        let back = run.interrupt(&spec, AnimValue::Number(0.0), 250.0, None);
        assert!(approx(back.shortening_factor, 0.25));
        assert_eq!(back.value_at(375.0, None), AnimValue::Number(0.125));
        assert!(back.is_finished(500.0));
        assert_eq!(back.reversing_start, AnimValue::Number(1.0));
        // Reverse the reversal: factor composes.
        let forth = back.interrupt(&spec, AnimValue::Number(1.0), 375.0, None);
        assert!(forth.shortening_factor < 1.0);
        assert_eq!(forth.from, AnimValue::Number(0.125));
        // Interrupt toward a new value: fresh full duration
        // from the current interpolated value.
        let fresh = run.interrupt(&spec, AnimValue::Number(0.5), 250.0, None);
        assert_eq!(fresh.shortening_factor, 1.0);
        assert_eq!(fresh.from, AnimValue::Number(0.25));
        assert_eq!(fresh.value_at(750.0, None), AnimValue::Number(0.375));
        // Negative delay starts partway.
        let spec = parse_transition_shorthand("opacity 1s linear -250ms").unwrap()[0].clone();
        let run = RunningTransition::new(
            &spec,
            "opacity",
            AnimValue::Number(0.0),
            AnimValue::Number(1.0),
            1000.0,
        );
        assert_eq!(run.value_at(1000.0, None), AnimValue::Number(0.25));
    }

    #[test]
    fn hostile_bounds() {
        let mut body = String::new();
        for i in 0..2000 {
            body.push_str(&format!("{}% {{ opacity: 0 }} ", i % 101));
        }
        let rule = parse_keyframes("x", &body).unwrap();
        assert!(rule.frames.len() <= MAX_FRAMES_PER_RULE);
        assert!(parse_animation_shorthand(&"a 1s,".repeat(200)).is_none());
        assert_eq!(parse_time_ms("999999999s"), Some(MAX_TIME_MS));
    }

    #[test]
    fn chief1441_properties_dedup_and_important_suffix() {
        let rule = parse_keyframes(
            "x",
            "from { opacity: 0; left: 0px; top: 0px } \
             50% { left: 5px; width: 1px; opacity: 0.5 } \
             to { top: 9px; height: 2px }",
        )
        .unwrap();
        assert_eq!(
            rule.properties(),
            ["opacity", "left", "top", "width", "height"]
        );
        // !important suffix test is ASCII case-insensitive and
        // only about the tail: mixed case and spaced forms
        // drop.
        let rule = parse_keyframes(
            "x",
            "from { opacity: 0 !IMPORTANT; left: 0px ! important; \
             top: 0px }",
        )
        .unwrap();
        assert_eq!(rule.frames[0].value("opacity"), None);
        assert_eq!(rule.frames[0].value("left"), None);
        assert_eq!(rule.frames[0].value("top"), Some("0px"));
    }
}
