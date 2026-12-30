//! Web Animations API model (Leap-22): the script-driven half
//! of the animation system, above the Leap-20 sampler
//! (`crate::css_anim`) and the Leap-21 paint-loop clock
//! (`crate::anim_clock`).
//!
//! What is real here, independent of the JS facades in
//! [`crate::js`]:
//!
//! - [`EffectTiming`]: delay / end delay / duration (`auto`
//!   kept distinct, sampled as 0) / iterations (fractional and
//!   infinite) / iteration start / direction / fill / easing,
//!   with the spec's active-duration, end-time and
//!   computed-timing (phase, progress, current iteration)
//!   arithmetic, including the exact-end and zero-duration
//!   edges.
//! - Keyframe normalization: offset distribution (a lone
//!   keyframe lands at offset 1, leading/trailing gaps pin to
//!   0/1, interior gaps distribute evenly), out-of-order and
//!   out-of-range offset refusal, per-keyframe easing and
//!   composite. Duplicate offsets stay in the stored list for
//!   `getKeyframes()` and merge (later declaration wins) only
//!   in the sampling view.
//! - [`KeyframeEffectModel`] sampling with composite
//!   `replace` / `add` / `accumulate` (per-keyframe composite
//!   overrides the effect composite at its endpoint) and
//!   iteration-composite `accumulate`, over the same
//!   interpolation core CSS animations use. Missing endpoints
//!   synthesize from the element's base values, per spec.
//! - [`WebAnimation`]: the `Animation` state machine --
//!   start/hold time, playback rate (including negative and
//!   zero), play / pause / cancel / finish / reverse,
//!   `currentTime` / `startTime` seeking, play-state
//!   derivation, finish/cancel event queueing, and the
//!   replaceable-animation auto-removal rule (a finished
//!   animation whose replace state is `active` is removed
//!   unless `persist()` was called; `commitStyles()` in the
//!   JS layer persists the values into inline style instead).
//!   Times are document-timeline milliseconds supplied by the
//!   caller, so the shell clock and the JS realm share one
//!   epoch and tests pin exact frames.
//!
//! Honest limits: play/pause apply immediately, so `pending`
//! is always false and the `ready` promise is already
//! resolved (the synchronous-subset contract, labeled in the
//! JS layer); there are no scroll/view timelines, no
//! `AnimationEffect` subclasses beyond `KeyframeEffect`, no
//! pseudo-element targets, and CSS animations/transitions are
//! not yet reflected as `CSSAnimation`/`CSSTransition`
//! objects in `getAnimations()` (script animations only).
//! Element identity is the child-index DOM path, the same
//! addressing JS handles and the clock already share.

use std::cell::RefCell;
use std::rc::Rc;

use crate::css_anim::{
    parse_anim_value, AnimValue, AnimationDirection, FillMode, Keyframe, TimingFunction,
    MAX_DECLS_PER_FRAME, MAX_FRAMES_PER_RULE, MAX_TIME_MS,
};

/// A keyframe effect shared between the JS facade that
/// created it (`new KeyframeEffect(...)` keeps identity when
/// attached) and the animation sampling it.
pub type SharedEffect = Rc<RefCell<KeyframeEffectModel>>;

/// Bounds for hostile pages: past these, extra animations are
/// refused by the JS layer, never guessed at.
pub const MAX_WEB_ANIMATIONS: usize = 4096;
/// Distinct properties one effect may animate (see
/// `normalize_keyframes`).
pub const MAX_DISTINCT_PROPERTIES: usize = 512;
/// Queued finish/cancel events per animation. A synchronous
/// play/cancel loop re-arms the transitions each iteration;
/// without a cap the queue grows unboundedly before the JS
/// layer's next drain checkpoint. Excess events coalesce
/// (dropped) past the cap -- the state machine itself is
/// unaffected.
pub const MAX_QUEUED_EVENTS: usize = 1024;
pub const MAX_ANIM_ID_CHARS: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Composite {
    #[default]
    Replace,
    Add,
    Accumulate,
}

impl Composite {
    pub fn parse(text: &str) -> Option<Composite> {
        match text {
            "replace" => Some(Composite::Replace),
            "add" => Some(Composite::Add),
            "accumulate" => Some(Composite::Accumulate),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Composite::Replace => "replace",
            Composite::Add => "add",
            Composite::Accumulate => "accumulate",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IterationComposite {
    #[default]
    Replace,
    Accumulate,
}

impl IterationComposite {
    pub fn parse(text: &str) -> Option<IterationComposite> {
        match text {
            "replace" => Some(IterationComposite::Replace),
            "accumulate" => Some(IterationComposite::Accumulate),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            IterationComposite::Replace => "replace",
            IterationComposite::Accumulate => "accumulate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplaceState {
    Active,
    Removed,
    Persisted,
}

impl ReplaceState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReplaceState::Active => "active",
            ReplaceState::Removed => "removed",
            ReplaceState::Persisted => "persisted",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlayState {
    Idle,
    Running,
    Paused,
    Finished,
}

impl PlayState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PlayState::Idle => "idle",
            PlayState::Running => "running",
            PlayState::Paused => "paused",
            PlayState::Finished => "finished",
        }
    }
}

/// `EffectTiming` / `OptionalEffectTiming` after validation.
/// `duration_ms: None` is the spec's `"auto"` (sampled as 0
/// for a keyframe effect, reported back as `"auto"`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EffectTiming {
    pub delay_ms: f64,
    pub end_delay_ms: f64,
    pub duration_ms: Option<f64>,
    pub iterations: f64,
    pub iteration_start: f64,
    pub direction: AnimationDirection,
    pub fill: FillMode,
    pub easing: TimingFunction,
}

impl Default for EffectTiming {
    fn default() -> Self {
        EffectTiming {
            delay_ms: 0.0,
            end_delay_ms: 0.0,
            duration_ms: None,
            iterations: 1.0,
            iteration_start: 0.0,
            direction: AnimationDirection::Normal,
            fill: FillMode::None,
            // WAAPI's default easing is `linear`, unlike the
            // CSS `animation-timing-function` initial `ease`.
            easing: TimingFunction::Linear,
        }
    }
}

impl EffectTiming {
    pub fn duration_or_zero(&self) -> f64 {
        self.duration_ms.unwrap_or(0.0)
    }

    /// duration x iterations, with the 0 x infinite edge
    /// resolved to 0 (a zero-duration effect has no active
    /// interval however often it repeats).
    pub fn active_duration_ms(&self) -> f64 {
        let duration = self.duration_or_zero();
        if duration <= 0.0 || self.iterations <= 0.0 {
            0.0
        } else {
            duration * self.iterations
        }
    }

    pub fn end_time_ms(&self) -> f64 {
        self.delay_ms + self.active_duration_ms() + self.end_delay_ms
    }

    /// Validate one timing update; `Err` carries the spec
    /// error name the JS layer throws (`TypeError` for
    /// negative duration/iterations/iterationStart).
    pub fn validate(&self) -> Result<(), String> {
        if let Some(duration) = self.duration_ms {
            if !duration.is_finite() || duration < 0.0 {
                return Err("duration must be a non-negative number".into());
            }
        }
        if self.iterations.is_nan() || self.iterations < 0.0 {
            return Err("iterations must be a non-negative number".into());
        }
        if !self.iteration_start.is_finite() || self.iteration_start < 0.0 {
            return Err("iterationStart must be a non-negative number".into());
        }
        if !self.delay_ms.is_finite() || !self.end_delay_ms.is_finite() {
            return Err("delay and endDelay must be finite numbers".into());
        }
        Ok(())
    }

    fn clamped(mut self) -> EffectTiming {
        self.delay_ms = self.delay_ms.clamp(-MAX_TIME_MS, MAX_TIME_MS);
        self.end_delay_ms = self.end_delay_ms.clamp(-MAX_TIME_MS, MAX_TIME_MS);
        if let Some(duration) = self.duration_ms {
            self.duration_ms = Some(duration.clamp(0.0, MAX_TIME_MS));
        }
        self
    }
}

/// Directed progress for an iteration (direction applied to
/// the raw in-iteration progress).
fn directed_progress(direction: AnimationDirection, iteration: f64, progress: f64) -> f64 {
    let odd = (iteration.floor() as i64).rem_euclid(2) == 1;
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

/// The `ComputedEffectTiming` values at one local time.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ComputedTiming {
    pub end_time_ms: f64,
    pub active_duration_ms: f64,
    pub local_time_ms: Option<f64>,
    pub progress: Option<f64>,
    pub current_iteration: Option<f64>,
}

/// Where an effect sits at `local_ms` (the animation's
/// current time): phase progress after fill, direction,
/// iteration start and the exact-end rules. `progress: None`
/// means the effect does not apply at this time.
pub fn computed_timing(timing: &EffectTiming, local_ms: Option<f64>) -> ComputedTiming {
    let active_duration = timing.active_duration_ms();
    let end_time = timing.end_time_ms();
    let mut out = ComputedTiming {
        end_time_ms: end_time,
        active_duration_ms: active_duration,
        local_time_ms: local_ms,
        progress: None,
        current_iteration: None,
    };
    let Some(local) = local_ms else {
        return out;
    };
    if timing.iterations <= 0.0 {
        return out;
    }
    let duration = timing.duration_or_zero();
    // Final (iteration, raw progress) of the active interval,
    // honoring iteration start: the total iteration span is
    // [iteration_start, iteration_start + iterations].
    let final_state = |timing: &EffectTiming| -> (f64, f64) {
        let total = timing.iteration_start + timing.iterations;
        if !total.is_finite() {
            // Zero duration x infinite iterations (active
            // duration 0): fract(inf) is NaN, which used to
            // flow into sampling and panic on the segment
            // lookup. The end state holds at progress 1.
            return (timing.iteration_start.floor(), 1.0);
        }
        if total.fract() == 0.0 && total >= 1.0 {
            (total - 1.0, 1.0)
        } else {
            (total.floor(), total.fract())
        }
    };
    let active_time = local - timing.delay_ms;
    if active_time < 0.0 {
        // Before phase: fill backwards/both holds the directed
        // start state (iteration start included).
        if matches!(timing.fill, FillMode::Backwards | FillMode::Both) {
            let iteration = timing.iteration_start.floor();
            let progress = timing.iteration_start.fract();
            out.current_iteration = Some(iteration);
            out.progress = Some(directed_progress(timing.direction, iteration, progress));
        }
        return out;
    }
    if local >= end_time && active_duration.is_finite() {
        // After phase. A zero active duration with no end
        // delay lands here the instant the delay elapses.
        if matches!(timing.fill, FillMode::Forwards | FillMode::Both) {
            let (iteration, progress) = final_state(timing);
            out.current_iteration = Some(iteration);
            out.progress = Some(directed_progress(timing.direction, iteration, progress));
        }
        return out;
    }
    // Active phase (including the end-delay tail, where the
    // final state holds).
    if duration <= 0.0 || active_time >= active_duration {
        let (iteration, progress) = final_state(timing);
        out.current_iteration = Some(iteration);
        out.progress = Some(directed_progress(timing.direction, iteration, progress));
        return out;
    }
    let total = timing.iteration_start + active_time / duration;
    let iteration = total.floor();
    let progress = total - iteration;
    out.current_iteration = Some(iteration);
    out.progress = Some(directed_progress(timing.direction, iteration, progress));
    out
}

// ------------------------------------------------------------------
// Keyframes
// ------------------------------------------------------------------

/// One keyframe as the JS layer decoded it, before offset
/// distribution. Declarations are kebab-case property names
/// with raw CSS values, in author order.
#[derive(Clone, Debug, PartialEq)]
pub struct RawKeyframe {
    pub offset: Option<f64>,
    pub easing: Option<TimingFunction>,
    pub composite: Option<Composite>,
    pub declarations: Vec<(String, String)>,
}

/// Normalize raw keyframes: distribute missing offsets,
/// refuse out-of-range / out-of-order offsets. Returns the
/// stored frames (duplicates kept, for `getKeyframes()`)
/// plus the parallel per-frame composite list.
pub fn normalize_keyframes(
    raw: Vec<RawKeyframe>,
) -> Result<(Vec<Keyframe>, Vec<Option<Composite>>), String> {
    if raw.len() > MAX_FRAMES_PER_RULE {
        return Err(format!(
            "too many keyframes ({} over the {MAX_FRAMES_PER_RULE} bound)",
            raw.len()
        ));
    }
    let mut offsets: Vec<Option<f64>> = Vec::with_capacity(raw.len());
    let mut last_specified: Option<f64> = None;
    for frame in &raw {
        if let Some(offset) = frame.offset {
            if !offset.is_finite() || !(0.0..=1.0).contains(&offset) {
                return Err("keyframe offset must be between 0 and 1".into());
            }
            if let Some(previous) = last_specified {
                if offset < previous {
                    return Err("keyframe offsets must be in ascending order".into());
                }
            }
            last_specified = Some(offset);
        }
        offsets.push(frame.offset);
    }
    // Offset distribution (spec): a lone keyframe is the end
    // state; otherwise the first pins to 0, the last to 1,
    // and interior gaps spread evenly between neighbors.
    let n = offsets.len();
    let mut computed: Vec<f64> = offsets.iter().map(|o| o.unwrap_or(0.0)).collect();
    if n == 1 {
        if offsets[0].is_none() {
            computed[0] = 1.0;
        }
    } else if n > 1 {
        if offsets[0].is_none() {
            computed[0] = 0.0;
            offsets[0] = Some(0.0);
        }
        if offsets[n - 1].is_none() {
            computed[n - 1] = 1.0;
            offsets[n - 1] = Some(1.0);
        }
        let mut i = 0;
        while i < n {
            if offsets[i].is_some() || i == 0 || i == n - 1 {
                i += 1;
                continue;
            }
            // A run of unspecified offsets between i-1 and j.
            let start = computed[i - 1];
            let mut j = i;
            while j < n && offsets[j].is_none() {
                j += 1;
            }
            let end = if j < n { computed[j] } else { 1.0 };
            let span = (j - (i - 1)) as f64;
            for (k, slot) in computed.iter_mut().enumerate().take(j).skip(i) {
                *slot = start + (end - start) * ((k - (i - 1)) as f64 / span);
            }
            i = j;
        }
    }
    // Distinct-property budget: per-frame/per-rule caps
    // alone allowed 512 x 128 = 65,536 distinct properties,
    // making every sample quadratic. Real effects animate
    // a handful; 512 distinct is far past legitimate use.
    // Count *all* declarations, not just the first
    // MAX_DECLS_PER_FRAME per frame: truncation to that cap
    // happens below, so counting only the kept prefix let
    // one frame carrying >512 distinct properties past the
    // first 128 slip the stated bound. The set check exits
    // as soon as the bound is exceeded, so counting all
    // stays bounded by the first 513 distinct names plus
    // duplicates already seen.
    {
        let mut distinct: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for frame in &raw {
            for (name, _) in &frame.declarations {
                distinct.insert(name.as_str());
                if distinct.len() > MAX_DISTINCT_PROPERTIES {
                    return Err(format!(
                        "too many distinct animated properties (over the {MAX_DISTINCT_PROPERTIES} bound)"
                    ));
                }
            }
        }
    }
    let mut frames = Vec::with_capacity(n);
    let mut composites = Vec::with_capacity(n);
    for (frame, offset) in raw.into_iter().zip(computed) {
        let mut declarations = frame.declarations;
        declarations.truncate(MAX_DECLS_PER_FRAME);
        frames.push(Keyframe {
            offset,
            declarations,
            timing: frame.easing,
        });
        composites.push(frame.composite);
    }
    Ok((frames, composites))
}

/// Merge duplicate offsets for sampling (later declaration
/// wins per property; later easing/composite wins when set),
/// matching the CSS Animations duplicate-offset rule.
fn merged_frames(
    frames: &[Keyframe],
    composites: &[Option<Composite>],
) -> (Vec<Keyframe>, Vec<Option<Composite>>) {
    let mut out_frames: Vec<Keyframe> = Vec::new();
    let mut out_composites: Vec<Option<Composite>> = Vec::new();
    for (frame, composite) in frames.iter().zip(composites.iter()) {
        if let Some(index) = out_frames.iter().position(|f| f.offset == frame.offset) {
            let existing = &mut out_frames[index];
            for (name, value) in &frame.declarations {
                if let Some(slot) = existing.declarations.iter_mut().find(|(n, _)| n == name) {
                    slot.1 = value.clone();
                } else if existing.declarations.len() < MAX_DECLS_PER_FRAME {
                    existing.declarations.push((name.clone(), value.clone()));
                }
            }
            if frame.timing.is_some() {
                existing.timing = frame.timing;
            }
            if composite.is_some() {
                out_composites[index] = *composite;
            }
        } else {
            out_frames.push(frame.clone());
            out_composites.push(*composite);
        }
    }
    (out_frames, out_composites)
}

/// Add two animated values for composite `add`/`accumulate`.
/// `None` = not addable (the caller keeps the keyframe value,
/// the discrete fallback).
pub fn add_values(base: &AnimValue, value: &AnimValue) -> Option<AnimValue> {
    match (base, value) {
        (AnimValue::Number(a), AnimValue::Number(b)) => Some(AnimValue::Number(a + b)),
        (AnimValue::Number(a), AnimValue::Dimension(b, unit)) if *a == 0.0 => {
            Some(AnimValue::Dimension(*b, unit.clone()))
        }
        (AnimValue::Dimension(a, unit), AnimValue::Number(b)) if *b == 0.0 => {
            Some(AnimValue::Dimension(*a, unit.clone()))
        }
        (AnimValue::Dimension(a, ua), AnimValue::Dimension(b, ub)) if ua == ub => {
            Some(AnimValue::Dimension(a + b, ua.clone()))
        }
        (AnimValue::Color(a), AnimValue::Color(b)) => {
            Some(AnimValue::Color(crate::engine::CssColor {
                r: (a.r as u16 + b.r as u16).min(255) as u8,
                g: (a.g as u16 + b.g as u16).min(255) as u8,
                b: (a.b as u16 + b.b as u16).min(255) as u8,
                a: (a.a as u16 + b.a as u16).min(255) as u8,
            }))
        }
        _ => None,
    }
}

fn sub_values(end: &AnimValue, start: &AnimValue) -> Option<AnimValue> {
    match (end, start) {
        (AnimValue::Number(a), AnimValue::Number(b)) => Some(AnimValue::Number(a - b)),
        (AnimValue::Dimension(a, ua), AnimValue::Dimension(b, ub)) if ua == ub => {
            Some(AnimValue::Dimension(a - b, ua.clone()))
        }
        _ => None,
    }
}

fn scale_value(value: &AnimValue, factor: f64) -> Option<AnimValue> {
    match value {
        AnimValue::Number(n) => Some(AnimValue::Number(n * factor)),
        AnimValue::Dimension(n, unit) => Some(AnimValue::Dimension(n * factor, unit.clone())),
        _ => None,
    }
}

// ------------------------------------------------------------------
// Keyframe effect
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub struct KeyframeEffectModel {
    /// Child-index DOM path of the target; `None` = no target
    /// (a detached `new Animation(effect)` still runs its
    /// clock and events, it just paints nothing).
    pub target: Option<Vec<usize>>,
    pub frames: Vec<Keyframe>,
    pub frame_composites: Vec<Option<Composite>>,
    pub timing: EffectTiming,
    pub composite: Composite,
    pub iteration_composite: IterationComposite,
}

impl KeyframeEffectModel {
    pub fn new(
        target: Option<Vec<usize>>,
        raw: Vec<RawKeyframe>,
        timing: EffectTiming,
        composite: Composite,
        iteration_composite: IterationComposite,
    ) -> Result<KeyframeEffectModel, String> {
        timing.validate()?;
        let (frames, frame_composites) = normalize_keyframes(raw)?;
        Ok(KeyframeEffectModel {
            target,
            frames,
            frame_composites,
            timing: timing.clamped(),
            composite,
            iteration_composite,
        })
    }

    pub fn set_keyframes(&mut self, raw: Vec<RawKeyframe>) -> Result<(), String> {
        let (frames, frame_composites) = normalize_keyframes(raw)?;
        self.frames = frames;
        self.frame_composites = frame_composites;
        Ok(())
    }

    pub fn update_timing(&mut self, timing: EffectTiming) -> Result<(), String> {
        timing.validate()?;
        self.timing = timing.clamped();
        Ok(())
    }

    /// Properties this effect animates, first-seen order.
    pub fn properties(&self) -> Vec<String> {
        // First-seen order, membership via set: the
        // contains-rescan was quadratic in declarations.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut out: Vec<String> = Vec::new();
        for frame in &self.frames {
            for (name, _) in &frame.declarations {
                if seen.insert(name.as_str()) {
                    out.push(name.clone());
                }
            }
        }
        out
    }

    /// Sample at a local time against the element's base
    /// (non-animated) values. Empty = does not apply now.
    pub fn sample(
        &self,
        local_ms: Option<f64>,
        base: &[(String, String)],
    ) -> Vec<(String, AnimValue)> {
        let computed = computed_timing(&self.timing, local_ms);
        let Some(progress) = computed.progress else {
            return Vec::new();
        };
        let iteration = computed.current_iteration.unwrap_or(0.0);
        self.sample_at_progress(progress, iteration, base)
    }

    /// Sample at a directed progress within `iteration`
    /// (composite arithmetic needs the iteration count).
    pub fn sample_at_progress(
        &self,
        progress: f64,
        iteration: f64,
        base: &[(String, String)],
    ) -> Vec<(String, AnimValue)> {
        if progress.is_nan() {
            return Vec::new();
        }
        let progress = progress.clamp(0.0, 1.0);
        let (frames, composites) = merged_frames(&self.frames, &self.frame_composites);
        // Points per property in one pass over the merged
        // frames (last declaration in a frame wins, matching
        // `Keyframe::value`), instead of rescanning every
        // frame's declarations per property per sample.
        type Point = (f64, AnimValue, Option<TimingFunction>, Option<Composite>);
        let mut points_by_property: std::collections::HashMap<String, Vec<Point>> =
            std::collections::HashMap::new();
        for (frame, composite) in frames.iter().zip(composites.iter()) {
            let mut seen_in_frame: std::collections::HashSet<&str> =
                std::collections::HashSet::new();
            for (name, value) in frame.declarations.iter().rev() {
                if seen_in_frame.insert(name.as_str()) {
                    points_by_property.entry(name.clone()).or_default().push((
                        frame.offset,
                        parse_anim_value(value),
                        frame.timing,
                        *composite,
                    ));
                }
            }
        }
        // Points were pushed frame by frame but each frame's
        // declarations in reverse; per property that is still
        // frame order (one point per frame at most).
        // Base values: last wins, parsed once, and only
        // for animated properties (the base list is the
        // element's whole computed style).
        let properties = self.properties();
        let animated: std::collections::HashSet<&str> =
            properties.iter().map(|p| p.as_str()).collect();
        let mut base_by_property: std::collections::HashMap<&str, AnimValue> =
            std::collections::HashMap::new();
        for (name, value) in base {
            if animated.contains(name.as_str()) {
                base_by_property.insert(name.as_str(), parse_anim_value(value));
            }
        }
        let mut out = Vec::new();
        for property in properties {
            let mut points: Vec<Point> = points_by_property.remove(&property).unwrap_or_default();
            let base_value = base_by_property.get(property.as_str()).cloned();
            if points.first().map(|p| p.0) != Some(0.0) {
                if let Some(b) = &base_value {
                    points.insert(0, (0.0, b.clone(), None, Some(Composite::Replace)));
                }
            }
            if points.last().map(|p| p.0) != Some(1.0) {
                if let Some(b) = &base_value {
                    points.push((1.0, b.clone(), None, Some(Composite::Replace)));
                }
            }
            if points.is_empty() {
                continue;
            }
            // Composite one endpoint against the base value.
            // `accumulate` (effect- or iteration-level) adds
            // whole elapsed iterations of the end-minus-start
            // delta on top.
            let delta = match (points.first(), points.last()) {
                (Some(first), Some(last)) => sub_values(&last.1, &first.1),
                _ => None,
            };
            let compose = |value: &AnimValue, frame_composite: Option<Composite>| -> AnimValue {
                let mode = frame_composite.unwrap_or(self.composite);
                let mut result = value.clone();
                match mode {
                    Composite::Replace => {}
                    Composite::Add | Composite::Accumulate => {
                        if let Some(b) = &base_value {
                            if let Some(added) = add_values(b, &result) {
                                result = added;
                            }
                        }
                    }
                }
                let accumulate_iterations = mode == Composite::Accumulate
                    || self.iteration_composite == IterationComposite::Accumulate;
                if accumulate_iterations && iteration > 0.0 {
                    if let Some(extra) = delta
                        .as_ref()
                        .and_then(|d| scale_value(d, iteration))
                        .and_then(|scaled| add_values(&scaled, &result))
                    {
                        result = extra;
                    }
                }
                result
            };
            let value = if progress <= points[0].0 {
                compose(&points[0].1, points[0].3)
            } else if progress >= points[points.len() - 1].0 {
                let last = &points[points.len() - 1];
                compose(&last.1, last.3)
            } else {
                // Fallible: a non-finite/unsorted offset
                // must degrade by holding the first point,
                // never panic and never jump to the end
                // value before the animation has started.
                // (Progress before the first offset is
                // already held above; this covers offsets
                // no segment brackets.)
                let Some(seg) = points
                    .windows(2)
                    .find(|w| progress >= w[0].0 && progress <= w[1].0)
                else {
                    out.push((property, compose(&points[0].1, points[0].3)));
                    continue;
                };
                let span = seg[1].0 - seg[0].0;
                let local = if span > 0.0 {
                    (progress - seg[0].0) / span
                } else {
                    1.0
                };
                let timing = seg[0].2.unwrap_or(self.timing.easing);
                let from = compose(&seg[0].1, seg[0].3);
                let to = compose(&seg[1].1, seg[1].3);
                AnimValue::blend(&from, &to, timing.evaluate(local), None)
            };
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
}

// ------------------------------------------------------------------
// Animation state machine
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebAnimEvent {
    Finish,
    Cancel,
}

impl WebAnimEvent {
    pub fn event_type(&self) -> &'static str {
        match self {
            WebAnimEvent::Finish => "finish",
            WebAnimEvent::Cancel => "cancel",
        }
    }
}

/// One script animation. Shared between the JS realm (which
/// creates and drives it) and the shell clock (which ticks
/// and samples it) as `Rc<RefCell<WebAnimation>>`.
#[derive(Clone, Debug)]
pub struct WebAnimation {
    pub id: u64,
    pub id_string: String,
    pub effect: Option<SharedEffect>,
    pub start_time_ms: Option<f64>,
    pub hold_time_ms: Option<f64>,
    pub playback_rate: f64,
    pub replace_state: ReplaceState,
    /// Finish/cancel events queued for the JS layer to
    /// dispatch at its next checkpoint (spec: these events
    /// are queued tasks, never synchronous).
    pub events: Vec<WebAnimEvent>,
    /// Whether the finish transition already fired for the
    /// current run (reset by play/cancel/seek back inside).
    finished_fired: bool,
}

impl WebAnimation {
    /// A running animation starting at timeline time `now_ms`
    /// (the `element.animate()` shape).
    pub fn new(id: u64, effect: KeyframeEffectModel, now_ms: f64) -> WebAnimation {
        WebAnimation::with_shared_effect(id, Rc::new(RefCell::new(effect)), now_ms)
    }

    pub fn with_shared_effect(id: u64, effect: SharedEffect, now_ms: f64) -> WebAnimation {
        WebAnimation {
            id,
            id_string: String::new(),
            effect: Some(effect),
            start_time_ms: Some(now_ms),
            hold_time_ms: None,
            playback_rate: 1.0,
            replace_state: ReplaceState::Active,
            events: Vec::new(),
            finished_fired: false,
        }
    }

    /// An idle animation (the `new Animation(effect)` shape:
    /// no start/hold time until `play()`).
    pub fn idle(id: u64, effect: Option<SharedEffect>) -> WebAnimation {
        WebAnimation {
            id,
            id_string: String::new(),
            effect,
            start_time_ms: None,
            hold_time_ms: None,
            playback_rate: 1.0,
            replace_state: ReplaceState::Active,
            events: Vec::new(),
            finished_fired: false,
        }
    }

    fn queue_event(&mut self, event: WebAnimEvent) {
        if self.events.len() < MAX_QUEUED_EVENTS {
            self.events.push(event);
        }
    }

    pub fn end_time_ms(&self) -> f64 {
        self.effect
            .as_ref()
            .map(|e| e.borrow().timing.end_time_ms())
            .unwrap_or(0.0)
    }

    pub fn current_time_ms(&self, now_ms: f64) -> Option<f64> {
        if let Some(hold) = self.hold_time_ms {
            return Some(hold);
        }
        self.start_time_ms
            .map(|start| (now_ms - start) * self.playback_rate)
    }

    fn at_finish_boundary(&self, current: f64) -> bool {
        if self.playback_rate > 0.0 {
            current >= self.end_time_ms()
        } else if self.playback_rate < 0.0 {
            current <= 0.0
        } else {
            false
        }
    }

    pub fn play_state(&self, now_ms: f64) -> PlayState {
        let Some(current) = self.current_time_ms(now_ms) else {
            return PlayState::Idle;
        };
        if self.at_finish_boundary(current) && self.end_time_ms().is_finite() {
            return PlayState::Finished;
        }
        if self.hold_time_ms.is_some() {
            PlayState::Paused
        } else {
            PlayState::Running
        }
    }

    /// Advance bookkeeping to `now_ms`: fire the finish
    /// transition once (queue the event, auto-remove a
    /// replaceable animation). Returns whether anything
    /// changed (the shell repaints / the JS layer drains).
    pub fn tick(&mut self, now_ms: f64) -> bool {
        if self.finished_fired {
            return false;
        }
        if self.play_state(now_ms) != PlayState::Finished {
            return false;
        }
        self.finished_fired = true;
        self.queue_event(WebAnimEvent::Finish);
        if self.replace_state == ReplaceState::Active {
            // Replaceable-animation removal: a finished
            // animation leaves getAnimations() and stops
            // applying unless persist() pinned it (or
            // commitStyles() wrote its values inline).
            self.replace_state = ReplaceState::Removed;
        }
        true
    }

    pub fn play(&mut self, now_ms: f64) {
        let end = self.end_time_ms();
        let current = self.current_time_ms(now_ms);
        let needs_reset = match current {
            None => true,
            Some(t) if self.playback_rate > 0.0 && t >= end => true,
            Some(t) if self.playback_rate < 0.0 && t <= 0.0 => true,
            _ => false,
        };
        if needs_reset {
            self.hold_time_ms = Some(if self.playback_rate < 0.0 {
                if end.is_finite() {
                    end
                } else {
                    0.0
                }
            } else {
                0.0
            });
        }
        // Convert hold -> running at the current rate. A zero
        // rate stays held (playState paused) per spec.
        if self.playback_rate != 0.0 {
            let hold = self.hold_time_ms.take().unwrap_or(0.0);
            self.start_time_ms = Some(now_ms - hold / self.playback_rate);
        } else if self.hold_time_ms.is_none() {
            self.hold_time_ms = Some(0.0);
            self.start_time_ms = None;
        }
        self.replace_state = if self.replace_state == ReplaceState::Persisted {
            ReplaceState::Persisted
        } else {
            ReplaceState::Active
        };
        if self.play_state(now_ms) != PlayState::Finished {
            self.finished_fired = false;
        }
    }

    pub fn pause(&mut self, now_ms: f64) {
        let end = self.end_time_ms();
        let hold = match self.current_time_ms(now_ms) {
            Some(t) => t,
            None if self.playback_rate < 0.0 && end.is_finite() => end,
            None => 0.0,
        };
        self.hold_time_ms = Some(hold);
        self.start_time_ms = None;
    }

    pub fn cancel(&mut self, now_ms: f64) {
        let was_idle = self.play_state(now_ms) == PlayState::Idle;
        self.start_time_ms = None;
        self.hold_time_ms = None;
        self.finished_fired = false;
        if self.replace_state == ReplaceState::Removed {
            self.replace_state = ReplaceState::Active;
        }
        if !was_idle {
            self.queue_event(WebAnimEvent::Cancel);
        }
    }

    /// `finish()`: jump to the boundary the rate points at.
    /// `Err` = the spec's `InvalidStateError` (infinite end
    /// time at a positive rate, or no effect).
    pub fn finish(&mut self, now_ms: f64) -> Result<(), String> {
        if self.effect.is_none() {
            return Err("finish() with no effect".into());
        }
        let end = self.end_time_ms();
        if self.playback_rate > 0.0 && !end.is_finite() {
            return Err("finish() on an animation with an infinite end time".into());
        }
        let _ = now_ms;
        self.hold_time_ms = Some(if self.playback_rate < 0.0 { 0.0 } else { end });
        self.start_time_ms = None;
        if !self.finished_fired {
            self.finished_fired = true;
            self.queue_event(WebAnimEvent::Finish);
        }
        if self.replace_state == ReplaceState::Active {
            self.replace_state = ReplaceState::Removed;
        }
        Ok(())
    }

    pub fn reverse(&mut self, now_ms: f64) -> Result<(), String> {
        if self.effect.is_none() {
            return Err("reverse() with no effect".into());
        }
        let end = self.end_time_ms();
        if !end.is_finite() && self.current_time_ms(now_ms).is_none() {
            return Err("reverse() on an idle animation with an infinite end time".into());
        }
        self.playback_rate = if self.playback_rate == 0.0 {
            -1.0
        } else {
            -self.playback_rate
        };
        // play() with the flipped rate: an idle/finished
        // animation starts from the boundary it now heads
        // away from; a mid-flight one keeps its position.
        let current = self.current_time_ms(now_ms);
        match current {
            None => {
                self.hold_time_ms = Some(if self.playback_rate < 0.0 && end.is_finite() {
                    end
                } else {
                    0.0
                });
            }
            Some(_) => {}
        }
        self.play(now_ms);
        Ok(())
    }

    pub fn set_current_time(&mut self, now_ms: f64, time_ms: f64) {
        if !time_ms.is_finite() {
            return;
        }
        if self.start_time_ms.is_some() && self.playback_rate != 0.0 {
            self.start_time_ms = Some(now_ms - time_ms / self.playback_rate);
            self.hold_time_ms = None;
        } else {
            self.hold_time_ms = Some(time_ms);
            self.start_time_ms = None;
        }
        if self.replace_state == ReplaceState::Removed
            && self.play_state(now_ms) != PlayState::Finished
        {
            self.replace_state = ReplaceState::Active;
        }
        if self.play_state(now_ms) != PlayState::Finished {
            self.finished_fired = false;
        }
    }

    pub fn set_start_time(&mut self, now_ms: f64, start_ms: Option<f64>) {
        match start_ms {
            Some(start) if start.is_finite() => {
                self.start_time_ms = Some(start);
                self.hold_time_ms = None;
            }
            _ => {
                // Setting startTime to null holds the current
                // time (spec), or idles when there is none.
                let current = self.current_time_ms(now_ms);
                self.start_time_ms = None;
                self.hold_time_ms = current;
            }
        }
        if self.play_state(now_ms) != PlayState::Finished {
            self.finished_fired = false;
        }
    }

    pub fn update_playback_rate(&mut self, now_ms: f64, rate: f64) {
        if !rate.is_finite() {
            return;
        }
        let current = self.current_time_ms(now_ms);
        self.playback_rate = rate;
        if self.start_time_ms.is_some() {
            match (current, rate) {
                (Some(t), r) if r != 0.0 => {
                    self.start_time_ms = Some(now_ms - t / r);
                }
                (Some(t), _) => {
                    self.hold_time_ms = Some(t);
                    self.start_time_ms = None;
                }
                _ => {}
            }
        }
        if self.play_state(now_ms) != PlayState::Finished {
            self.finished_fired = false;
        }
    }

    pub fn persist(&mut self) {
        self.replace_state = ReplaceState::Persisted;
    }

    /// Sampled values for the target element at `now_ms`;
    /// empty when removed, idle, or outside the fill window.
    pub fn sample(&self, now_ms: f64, base: &[(String, String)]) -> Vec<(String, AnimValue)> {
        if self.replace_state == ReplaceState::Removed {
            return Vec::new();
        }
        let Some(effect) = &self.effect else {
            return Vec::new();
        };
        effect.borrow().sample(self.current_time_ms(now_ms), base)
    }

    /// Next timeline time the shell should wake for this
    /// animation: frame cadence while the sampled values can
    /// change, one wake at the active-phase start while a
    /// positive delay is still elapsing, `None` when still.
    pub fn next_wakeup_ms(&self, now_ms: f64) -> Option<f64> {
        if self.play_state(now_ms) != PlayState::Running {
            return None;
        }
        let effect = self.effect.as_ref()?.borrow();
        let current = self.current_time_ms(now_ms)?;
        // Before phase with a forward rate: values are static
        // (fill hold or nothing) until the delay elapses.
        if self.playback_rate > 0.0 && current < effect.timing.delay_ms {
            let start = self.start_time_ms?;
            return Some(start + effect.timing.delay_ms / self.playback_rate);
        }
        Some(now_ms + crate::anim_clock::FRAME_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(offset: Option<f64>, decls: &[(&str, &str)]) -> RawKeyframe {
        RawKeyframe {
            offset,
            easing: None,
            composite: None,
            declarations: decls
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn timing(duration: f64) -> EffectTiming {
        EffectTiming {
            duration_ms: Some(duration),
            ..EffectTiming::default()
        }
    }

    fn effect(frames: Vec<RawKeyframe>, timing: EffectTiming) -> KeyframeEffectModel {
        KeyframeEffectModel::new(
            Some(vec![0, 1]),
            frames,
            timing,
            Composite::Replace,
            IterationComposite::Replace,
        )
        .unwrap()
    }

    fn width_at(effect: &KeyframeEffectModel, local: f64) -> Option<f64> {
        effect
            .sample(Some(local), &[("width".into(), "10px".into())])
            .into_iter()
            .find(|(n, _)| n == "width")
            .and_then(|(_, v)| match v {
                AnimValue::Dimension(n, unit) if unit == "px" => Some(n),
                _ => None,
            })
    }

    #[test]
    fn offset_distribution_and_refusals() {
        // Lone keyframe = end state.
        let (frames, _) = normalize_keyframes(vec![raw(None, &[("opacity", "0")])]).unwrap();
        assert_eq!(frames[0].offset, 1.0);
        // Interior gaps distribute evenly.
        let (frames, _) = normalize_keyframes(vec![
            raw(None, &[("opacity", "0")]),
            raw(None, &[("opacity", "0.5")]),
            raw(None, &[("opacity", "0.75")]),
            raw(None, &[("opacity", "1")]),
        ])
        .unwrap();
        let offsets: Vec<f64> = frames.iter().map(|f| f.offset).collect();
        assert_eq!(offsets, vec![0.0, 1.0 / 3.0, 2.0 / 3.0, 1.0]);
        // Around a specified offset.
        let (frames, _) = normalize_keyframes(vec![
            raw(None, &[]),
            raw(Some(0.6), &[]),
            raw(None, &[]),
            raw(None, &[]),
        ])
        .unwrap();
        assert_eq!(frames[0].offset, 0.0);
        assert!((frames[2].offset - 0.8).abs() < 1e-9);
        assert_eq!(frames[3].offset, 1.0);
        // Out of range / out of order refuse.
        assert!(normalize_keyframes(vec![raw(Some(1.5), &[])]).is_err());
        assert!(normalize_keyframes(vec![raw(Some(-0.1), &[])]).is_err());
        assert!(normalize_keyframes(vec![raw(Some(0.8), &[]), raw(Some(0.2), &[])]).is_err());
        // Duplicates are legal and kept.
        let (frames, _) =
            normalize_keyframes(vec![raw(Some(0.5), &[]), raw(Some(0.5), &[])]).unwrap();
        assert_eq!(frames.len(), 2);
    }

    #[test]
    fn computed_timing_phases_fill_and_edges() {
        let mut t = timing(1000.0);
        t.delay_ms = 200.0;
        t.end_delay_ms = 300.0;
        assert_eq!(t.active_duration_ms(), 1000.0);
        assert_eq!(t.end_time_ms(), 1500.0);
        // Before phase, fill none: does not apply.
        assert_eq!(computed_timing(&t, Some(100.0)).progress, None);
        t.fill = FillMode::Backwards;
        assert_eq!(computed_timing(&t, Some(100.0)).progress, Some(0.0));
        // Active midpoint.
        let mid = computed_timing(&t, Some(700.0));
        assert_eq!(mid.progress, Some(0.5));
        assert_eq!(mid.current_iteration, Some(0.0));
        // End-delay tail holds the final state.
        assert_eq!(computed_timing(&t, Some(1300.0)).progress, Some(1.0));
        // After phase needs fill forwards/both.
        assert_eq!(computed_timing(&t, Some(1600.0)).progress, None);
        t.fill = FillMode::Both;
        assert_eq!(computed_timing(&t, Some(1600.0)).progress, Some(1.0));
        // Idle (no local time) never applies.
        assert_eq!(computed_timing(&t, None).progress, None);
        // Fractional iterations end mid-iteration.
        let mut frac = timing(1000.0);
        frac.iterations = 2.5;
        frac.fill = FillMode::Forwards;
        let end = computed_timing(&frac, Some(9999.0));
        assert_eq!(end.current_iteration, Some(2.0));
        assert_eq!(end.progress, Some(0.5));
        // Iteration start shifts the span.
        let mut shifted = timing(1000.0);
        shifted.iteration_start = 0.5;
        let at_start = computed_timing(&shifted, Some(0.0));
        assert_eq!(at_start.current_iteration, Some(0.0));
        assert_eq!(at_start.progress, Some(0.5));
        // Infinite iterations: active duration infinite, still
        // sampling far out.
        let mut infinite = timing(1000.0);
        infinite.iterations = f64::INFINITY;
        assert!(infinite.active_duration_ms().is_infinite());
        assert_eq!(computed_timing(&infinite, Some(2500.0)).progress, Some(0.5));
        // Zero duration completes at the delay boundary.
        let mut zero = timing(0.0);
        zero.delay_ms = 100.0;
        zero.fill = FillMode::Both;
        assert_eq!(computed_timing(&zero, Some(50.0)).progress, Some(0.0));
        assert_eq!(computed_timing(&zero, Some(100.0)).progress, Some(1.0));
        // Zero iterations never applies.
        let mut none = timing(1000.0);
        none.iterations = 0.0;
        none.fill = FillMode::Both;
        assert_eq!(computed_timing(&none, Some(500.0)).progress, None);
        // Validation refusals.
        let mut bad = timing(-1.0);
        assert!(bad.validate().is_err());
        bad = timing(100.0);
        bad.iterations = -1.0;
        assert!(bad.validate().is_err());
        bad.iteration_start = -0.5;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn sampling_endpoints_composite_and_accumulate() {
        // Missing endpoints synthesize from base (10px).
        let grow = effect(vec![raw(None, &[("width", "110px")])], timing(1000.0));
        assert_eq!(width_at(&grow, 0.0), Some(10.0));
        assert_eq!(width_at(&grow, 500.0), Some(60.0));
        assert_eq!(width_at(&grow, 1000.0), None); // fill none, after
                                                   // Composite add: keyframe values add onto base.
        let mut add = effect(
            vec![
                raw(Some(0.0), &[("width", "0px")]),
                raw(Some(1.0), &[("width", "100px")]),
            ],
            timing(1000.0),
        );
        add.composite = Composite::Add;
        assert_eq!(width_at(&add, 500.0), Some(60.0)); // 10 + 50
                                                       // Iteration accumulate: second iteration adds a whole
                                                       // delta (100px) on top.
        let mut acc = effect(
            vec![
                raw(Some(0.0), &[("width", "0px")]),
                raw(Some(1.0), &[("width", "100px")]),
            ],
            EffectTiming {
                iterations: 3.0,
                ..timing(1000.0)
            },
        );
        acc.iteration_composite = IterationComposite::Accumulate;
        assert_eq!(width_at(&acc, 500.0), Some(50.0));
        assert_eq!(width_at(&acc, 1500.0), Some(150.0));
        assert_eq!(width_at(&acc, 2500.0), Some(250.0));
        // Per-keyframe composite overrides the effect mode at
        // its endpoint.
        let mut mixed = effect(
            vec![
                RawKeyframe {
                    offset: Some(0.0),
                    easing: None,
                    composite: Some(Composite::Add),
                    declarations: vec![("width".into(), "0px".into())],
                },
                raw(Some(1.0), &[("width", "110px")]),
            ],
            timing(1000.0),
        );
        mixed.composite = Composite::Replace;
        // Start endpoint composes to 10+0=10, end replaces at
        // 110: midpoint 60.
        assert_eq!(width_at(&mixed, 500.0), Some(60.0));
        // Duplicate offsets merge later-wins for sampling.
        let dup = effect(
            vec![
                raw(Some(0.0), &[("width", "0px")]),
                raw(Some(0.0), &[("width", "100px")]),
                raw(Some(1.0), &[("width", "200px")]),
            ],
            timing(1000.0),
        );
        assert_eq!(width_at(&dup, 0.0), Some(100.0));
        assert_eq!(dup.frames.len(), 3); // stored list unmerged
    }

    #[test]
    fn animation_state_machine() {
        let frames = vec![
            raw(Some(0.0), &[("opacity", "0")]),
            raw(Some(1.0), &[("opacity", "1")]),
        ];
        let mut anim = WebAnimation::new(1, effect(frames.clone(), timing(1000.0)), 100.0);
        assert_eq!(anim.play_state(100.0), PlayState::Running);
        assert_eq!(anim.current_time_ms(600.0), Some(500.0));
        // Pause holds, play resumes from the hold.
        anim.pause(600.0);
        assert_eq!(anim.play_state(5000.0), PlayState::Paused);
        assert_eq!(anim.current_time_ms(5000.0), Some(500.0));
        anim.play(5000.0);
        assert_eq!(anim.current_time_ms(5250.0), Some(750.0));
        // Finish transition fires once and auto-removes.
        assert!(anim.tick(5500.0));
        assert_eq!(anim.play_state(5500.0), PlayState::Finished);
        assert_eq!(anim.events, vec![WebAnimEvent::Finish]);
        assert_eq!(anim.replace_state, ReplaceState::Removed);
        assert!(!anim.tick(5600.0));
        assert!(anim.sample(5600.0, &[]).is_empty());
        // Play again revives from 0 and re-arms the event.
        anim.play(6000.0);
        assert_eq!(anim.replace_state, ReplaceState::Active);
        assert_eq!(anim.current_time_ms(6000.0), Some(0.0));
        // Cancel idles and queues cancel; a second cancel on
        // idle queues nothing.
        anim.cancel(6100.0);
        assert_eq!(anim.play_state(6100.0), PlayState::Idle);
        assert_eq!(anim.current_time_ms(6100.0), None);
        assert_eq!(anim.events.last(), Some(&WebAnimEvent::Cancel));
        let queued = anim.events.len();
        anim.cancel(6200.0);
        assert_eq!(anim.events.len(), queued);
        // finish() from idle jumps to the end; infinite end
        // refuses at a positive rate.
        anim.finish(6300.0).unwrap();
        assert_eq!(anim.current_time_ms(6300.0), Some(1000.0));
        let mut infinite = WebAnimation::new(
            2,
            effect(
                frames.clone(),
                EffectTiming {
                    iterations: f64::INFINITY,
                    ..timing(1000.0)
                },
            ),
            0.0,
        );
        assert!(infinite.finish(0.0).is_err());
        // Reverse from finished runs backwards to 0.
        let mut rev = WebAnimation::new(3, effect(frames.clone(), timing(1000.0)), 0.0);
        rev.finish(0.0).unwrap();
        rev.reverse(2000.0).unwrap();
        assert_eq!(rev.playback_rate, -1.0);
        assert_eq!(rev.current_time_ms(2500.0), Some(500.0));
        assert!(rev.tick(3000.0));
        assert_eq!(rev.play_state(3000.0), PlayState::Finished);
        // Seek + rate update preserve position.
        let mut seek = WebAnimation::new(4, effect(frames, timing(1000.0)), 0.0);
        seek.set_current_time(100.0, 250.0);
        assert_eq!(seek.current_time_ms(100.0), Some(250.0));
        seek.update_playback_rate(100.0, 2.0);
        assert_eq!(seek.current_time_ms(100.0), Some(250.0));
        assert_eq!(seek.current_time_ms(200.0), Some(450.0));
        // persist() pins a finished animation against removal.
        let mut pinned = WebAnimation::new(
            5,
            effect(
                vec![raw(None, &[("opacity", "0")])],
                EffectTiming {
                    fill: FillMode::Forwards,
                    ..timing(100.0)
                },
            ),
            0.0,
        );
        pinned.persist();
        assert!(pinned.tick(200.0));
        assert_eq!(pinned.replace_state, ReplaceState::Persisted);
        assert!(!pinned
            .sample(200.0, &[("opacity".into(), "1".into())])
            .is_empty());
    }

    #[test]
    fn wakeup_schedule() {
        let frames = vec![raw(None, &[("opacity", "0")])];
        let mut delayed = WebAnimation::new(
            1,
            effect(
                frames.clone(),
                EffectTiming {
                    delay_ms: 5000.0,
                    ..timing(1000.0)
                },
            ),
            0.0,
        );
        // One wake at the delay end, not frame cadence.
        assert_eq!(delayed.next_wakeup_ms(0.0), Some(5000.0));
        assert_eq!(delayed.next_wakeup_ms(5000.0), Some(5016.0));
        delayed.pause(100.0);
        assert_eq!(delayed.next_wakeup_ms(100.0), None);
        let done = WebAnimation::new(2, effect(frames, timing(100.0)), 0.0);
        assert_eq!(done.next_wakeup_ms(500.0), None); // finished
    }

    #[test]
    fn chief0641b_zero_duration_infinite_iterations_no_panic() {
        // duration 0 x iterations Infinity: final_state
        // used to yield NaN progress and panic sampling.
        let mut t = timing(0.0);
        t.iterations = f64::INFINITY;
        t.end_delay_ms = 1000.0;
        t.fill = FillMode::Forwards;
        let fx = effect(
            vec![
                raw(Some(0.0), &[("opacity", "0")]),
                raw(Some(1.0), &[("opacity", "1")]),
            ],
            t,
        );
        for local in [0.0, 500.0, 5000.0] {
            let computed = computed_timing(&fx.timing, Some(local));
            if let Some(progress) = computed.progress {
                assert!(progress.is_finite(), "local {local}");
            }
            let sampled = fx.sample(Some(local), &[]);
            assert!(!sampled.is_empty(), "local {local}");
        }
        // NaN progress samples empty, never panics.
        assert!(fx.sample_at_progress(f64::NAN, 0.0, &[]).is_empty());
    }

    #[test]
    fn chief0641b_event_queue_and_distinct_properties_bounded() {
        let fx = effect(
            vec![
                raw(Some(0.0), &[("opacity", "0")]),
                raw(Some(1.0), &[("opacity", "1")]),
            ],
            timing(1000.0),
        );
        let mut anim = WebAnimation::new(1, fx, 0.0);
        for _ in 0..(MAX_QUEUED_EVENTS + 500) {
            anim.play(0.0);
            anim.cancel(0.0);
        }
        assert!(anim.events.len() <= MAX_QUEUED_EVENTS);
        // Distinct-property budget refuses hostile effects.
        let mut frames = Vec::new();
        for f in 0..8 {
            let decls: Vec<(String, String)> = (0..128)
                .map(|i| (format!("prop-{f}-{i}"), "1".to_string()))
                .collect();
            frames.push(RawKeyframe {
                offset: None,
                easing: None,
                composite: None,
                declarations: decls,
            });
        }
        assert!(normalize_keyframes(frames).is_err());
        // properties() keeps first-seen order.
        let fx = effect(
            vec![
                raw(Some(0.0), &[("width", "1px"), ("opacity", "0")]),
                raw(Some(1.0), &[("opacity", "1"), ("height", "2px")]),
            ],
            timing(100.0),
        );
        assert_eq!(fx.properties(), vec!["width", "opacity", "height"]);
        assert_eq!(width_at(&fx, 50.0), Some(5.5));
    }

    #[test]
    fn chief0711_pre_first_offset_holds_first_point() {
        // Frames at 0.5/1.0, no base value (so no synthesized
        // 0.0 point): sampling at progress 0 must hold the
        // first point, not show the end value.
        let fx = effect(
            vec![
                raw(Some(0.5), &[("opacity", "0.25")]),
                raw(Some(1.0), &[("opacity", "1")]),
            ],
            timing(1000.0),
        );
        let sampled = fx.sample_at_progress(0.0, 0.0, &[]);
        assert_eq!(sampled.len(), 1);
        assert_eq!(sampled[0].0, "opacity");
        assert_eq!(sampled[0].1, AnimValue::Number(0.25));
        // Unbracketed segment (crafted non-finite offsets via
        // the public frame list) also degrades to the first
        // point, never the last.
        let mut crafted = fx.clone();
        crafted.frames[0].offset = f64::NAN;
        crafted.frames[1].offset = f64::NAN;
        let sampled = crafted.sample_at_progress(0.75, 0.0, &[]);
        assert_eq!(sampled.len(), 1);
        assert_eq!(sampled[0].1, AnimValue::Number(0.25));
    }

    #[test]
    fn chief0711_single_frame_distinct_property_cap_counts_all() {
        // One frame with >512 distinct properties: counting
        // only the first MAX_DECLS_PER_FRAME (128)
        // declarations let this past the 512 bound.
        let decls: Vec<(String, String)> = (0..(MAX_DISTINCT_PROPERTIES + 1))
            .map(|i| (format!("prop-{i}"), "1".to_string()))
            .collect();
        let frames = vec![RawKeyframe {
            offset: Some(0.0),
            easing: None,
            composite: None,
            declarations: decls,
        }];
        assert!(normalize_keyframes(frames).is_err());
        // Exactly at the bound in one frame still normalizes
        // (stored declarations truncate to the per-frame cap).
        let decls: Vec<(String, String)> = (0..MAX_DISTINCT_PROPERTIES)
            .map(|i| (format!("prop-{i}"), "1".to_string()))
            .collect();
        let (frames, _) = normalize_keyframes(vec![RawKeyframe {
            offset: Some(0.0),
            easing: None,
            composite: None,
            declarations: decls,
        }])
        .unwrap();
        assert_eq!(frames[0].declarations.len(), MAX_DECLS_PER_FRAME);
    }
}
