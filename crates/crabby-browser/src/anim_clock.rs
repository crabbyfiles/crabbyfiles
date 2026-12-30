//! Animation clock runtime (Leap-21): the paint-loop half of
//! CSS Transitions/Animations that Leap-20's model/sampler
//! (`crate::css_anim`) owed.
//!
//! What is real here:
//!
//! - [`AnimationRuntime`] is retained per loaded page. The
//!   shell calls [`AnimationRuntime::tick`] with a monotonic
//!   millisecond clock before each layout/paint; tick walks
//!   the document's computed styles once and reconciles:
//!   - CSS animations register when their spec first applies
//!     to an element (identity = child-index DOM path +
//!     animation list index), restart when the spec changes
//!     (anything but `animation-play-state`), freeze/resume
//!     on pause toggles by shifting the start time, and
//!     cancel when the spec or element goes away (including
//!     `display: none`, which generates no box to animate).
//!   - CSS transitions trigger when an animatable property's
//!     base (non-animated) computed value changes between
//!     ticks and the after-change style carries a matching
//!     `transition` spec -- including interruption with the
//!     Leap-20 reversing rules, and cancellation when the
//!     spec disappears mid-flight. The first tick after load
//!     only snapshots, so initial styles never transition
//!     (matching browsers: no transition on first style).
//!   - Due events are returned for the shell to dispatch into
//!     the page's JS realm: `animationstart`,
//!     `animationiteration`, `animationend`,
//!     `animationcancel`, `transitionrun`, `transitionstart`,
//!     `transitionend`, `transitioncancel`, each with the
//!     animation/property name and spec elapsed time.
//! - [`AnimationRuntime::overrides`] samples every running
//!   animation (later list entries win per property) and then
//!   every running transition (transitions sit above
//!   animations in the cascade) for one element at the frame
//!   time. The engine's layout consults it through
//!   `layout_document_animated`, so sampled values drive real
//!   layout and paint each frame -- width/height/margin/
//!   padding/offsets/font-size reflow, opacity/color/
//!   background/border repaint.
//! - [`AnimationRuntime::next_wakeup_ms`] tells the shell's
//!   event loop when the next frame is due (16ms cadence
//!   while anything is in its active phase, a single wake at
//!   the end of a long delay otherwise), so an idle page
//!   costs no frames and an animated page actually moves.
//!
//! Honest limits: element identity is the child-index path,
//! so a DOM mutation that shifts siblings can hand an
//! animation to a different element (the same addressing the
//! JS handles and layout hits already share). Animated
//! values apply to the property set the engine models (see
//! `engine::apply_animated_values`); `transform` is not
//! modeled on main yet, so transform keyframes sample but do
//! not move boxes. Percentage-vs-px interpolation resolves
//! only same-unit pairs (no reference box at sample time).
//! `::before`/`::after` animations are not clocked yet.
//! Iteration events coalesce to at most one per animation
//! per tick. Script animations (Leap-22, `crate::web_anim`)
//! join this clock: the shell adopts the page realm's
//! `element.animate()` animations into the runtime, tick
//! advances their finish bookkeeping (events queue back into
//! the realm), and overrides composite them between CSS
//! animations and CSS transitions, the cascade order.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::css_anim::{
    find_keyframes, sample_animation, transition_for, AnimValue, AnimationSpec, RunningTransition,
};
use crate::engine::{animatable_values, walk_computed_styles, ComputedStyle, Document};
use crate::web_anim::{PlayState, WebAnimation};

/// Bounds for hostile pages: past these, extra animations /
/// transitions / snapshots are dropped (counted in
/// [`AnimationRuntime::dropped`]), never guessed at.
pub const MAX_ACTIVE_ANIMATIONS: usize = 4096;
pub const MAX_ACTIVE_TRANSITIONS: usize = 4096;
pub const MAX_SNAPSHOT_ELEMENTS: usize = 20_000;
/// Frame cadence while anything is in its active phase.
pub const FRAME_MS: f64 = 16.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnimEventKind {
    AnimationStart,
    AnimationIteration,
    AnimationEnd,
    AnimationCancel,
    TransitionRun,
    TransitionStart,
    TransitionEnd,
    TransitionCancel,
}

impl AnimEventKind {
    pub fn event_type(&self) -> &'static str {
        match self {
            AnimEventKind::AnimationStart => "animationstart",
            AnimEventKind::AnimationIteration => "animationiteration",
            AnimEventKind::AnimationEnd => "animationend",
            AnimEventKind::AnimationCancel => "animationcancel",
            AnimEventKind::TransitionRun => "transitionrun",
            AnimEventKind::TransitionStart => "transitionstart",
            AnimEventKind::TransitionEnd => "transitionend",
            AnimEventKind::TransitionCancel => "transitioncancel",
        }
    }
    pub fn is_animation(&self) -> bool {
        matches!(
            self,
            AnimEventKind::AnimationStart
                | AnimEventKind::AnimationIteration
                | AnimEventKind::AnimationEnd
                | AnimEventKind::AnimationCancel
        )
    }
}

/// One due animation/transition event for the shell to
/// dispatch into the page realm. `name` is the animation
/// name or transitioned property; `elapsed_ms` is the spec
/// elapsed time (active-phase time, delay excluded, negative
/// delay counted as already elapsed).
#[derive(Clone, Debug, PartialEq)]
pub struct AnimEvent {
    pub path: Vec<usize>,
    pub kind: AnimEventKind,
    pub name: String,
    pub elapsed_ms: f64,
}

struct ActiveAnimation {
    path: Vec<usize>,
    index: usize,
    spec: AnimationSpec,
    /// Clock time the animation was applied; shifted forward
    /// by paused spans so `now - start_ms` is always the
    /// elapsed time the sampler expects.
    start_ms: f64,
    paused_since: Option<f64>,
    started: bool,
    last_iteration: i64,
    ended: bool,
}

impl ActiveAnimation {
    fn elapsed_at(&self, now_ms: f64) -> f64 {
        self.paused_since.unwrap_or(now_ms) - self.start_ms
    }
    fn name(&self) -> String {
        self.spec.name.clone().unwrap_or_default()
    }
    /// Active-phase elapsed (delay excluded), for events.
    fn active_elapsed(&self, now_ms: f64) -> f64 {
        (self.elapsed_at(now_ms) - self.spec.delay_ms).max(0.0)
    }
}

struct ActiveTransition {
    path: Vec<usize>,
    running: RunningTransition,
    start_fired: bool,
}

/// Retained animation/transition state for one loaded page.
#[derive(Default)]
pub struct AnimationRuntime {
    animations: Vec<ActiveAnimation>,
    transitions: Vec<ActiveTransition>,
    /// Script animations adopted from the page realm
    /// (Leap-22), shared state: JS methods mutate the same
    /// objects this clock ticks and samples.
    web: Vec<Rc<RefCell<WebAnimation>>>,
    /// Previous tick's base animatable values per element
    /// path: the before-change style transitions diff
    /// against.
    snapshots: Vec<(Vec<usize>, Vec<(String, AnimValue)>)>,
    /// Registrations dropped at the hostile-page bounds.
    pub dropped: usize,
}

fn spec_same_modulo_pause(a: &AnimationSpec, b: &AnimationSpec) -> bool {
    a.name == b.name
        && a.duration_ms == b.duration_ms
        && a.delay_ms == b.delay_ms
        && a.timing == b.timing
        && a.iteration_count == b.iteration_count
        && a.direction == b.direction
        && a.fill == b.fill
}

fn values_equal(a: &AnimValue, b: &AnimValue) -> bool {
    match (a, b) {
        (AnimValue::Number(x), AnimValue::Number(y)) => (x - y).abs() < 1e-9,
        (AnimValue::Dimension(x, ux), AnimValue::Dimension(y, uy)) => {
            ux == uy && (x - y).abs() < 1e-6
        }
        _ => a == b,
    }
}

/// The transition spec governing `property`, honoring the
/// shorthand parents the snapshot expands (`margin` covers
/// `margin-top`, `gap` covers `row-gap`, ...). Later matching
/// entries win, per `transition_for`; a shorthand entry and a
/// longhand entry compete by list position, approximated by
/// checking the exact name first only when it appears after
/// the shorthand -- kept simple: exact-name match wins over
/// shorthand, which matches author intent in practice.
fn governing_transition<'a>(
    specs: &'a [crate::css_anim::TransitionSpec],
    property: &str,
) -> Option<&'a crate::css_anim::TransitionSpec> {
    if let Some(spec) = transition_for(specs, property) {
        // `transition_for` also matches `all`; only return it
        // here when it matched by name or `all` and no later
        // shorthand entry overrides -- position comparison
        // below handles the shorthand case.
        let shorthand = shorthand_parent(property);
        if let Some(parent) = shorthand {
            let exact_pos = specs.iter().rposition(|s| s.matches(property));
            let parent_pos = specs.iter().rposition(|s| s.property == parent);
            if let (Some(e), Some(p)) = (exact_pos, parent_pos) {
                if p > e {
                    return specs.get(p);
                }
            }
        }
        return Some(spec);
    }
    shorthand_parent(property).and_then(|parent| specs.iter().rev().find(|s| s.property == parent))
}

fn shorthand_parent(property: &str) -> Option<&'static str> {
    match property {
        "margin-top" | "margin-right" | "margin-bottom" | "margin-left" => Some("margin"),
        "padding-top" | "padding-right" | "padding-bottom" | "padding-left" => Some("padding"),
        "background-color" => Some("background"),
        "row-gap" | "column-gap" => Some("gap"),
        _ => None,
    }
}

impl AnimationRuntime {
    pub fn new() -> AnimationRuntime {
        AnimationRuntime::default()
    }

    pub fn reset(&mut self) {
        *self = AnimationRuntime::default();
    }

    /// (running animations, running transitions) right now,
    /// for status reporting.
    pub fn active_counts(&self, now_ms: f64) -> (usize, usize) {
        let animations = self
            .animations
            .iter()
            .filter(|a| !a.ended && a.paused_since.is_none())
            .count()
            + self
                .web
                .iter()
                .filter(|a| a.borrow().play_state(now_ms) == PlayState::Running)
                .count();
        let transitions = self
            .transitions
            .iter()
            .filter(|t| !t.running.is_finished(now_ms))
            .count();
        (animations, transitions)
    }

    /// Whether any frame work is pending at `now_ms`
    /// (active phase, or a delay that will elapse).
    pub fn has_active(&self, now_ms: f64) -> bool {
        self.next_wakeup_ms(now_ms).is_some()
    }

    /// Next clock time at which the shell should tick+paint:
    /// `now + FRAME_MS` while anything is in its active
    /// phase, the delay-end instant when everything pending
    /// is still delayed, `None` when the page is still.
    pub fn next_wakeup_ms(&self, now_ms: f64) -> Option<f64> {
        let mut wake: Option<f64> = None;
        let mut consider = |t: f64| {
            wake = Some(match wake {
                Some(w) => w.min(t),
                None => t,
            });
        };
        for anim in &self.animations {
            if anim.ended || anim.paused_since.is_some() {
                continue;
            }
            let elapsed = anim.elapsed_at(now_ms);
            if elapsed < anim.spec.delay_ms {
                consider(anim.start_ms + anim.spec.delay_ms);
            } else {
                consider(now_ms + FRAME_MS);
            }
        }
        for trans in &self.transitions {
            if trans.running.is_finished(now_ms) {
                continue;
            }
            let active_at = trans.running.start_ms + trans.running.delay_ms;
            if now_ms < active_at {
                consider(active_at);
            } else {
                consider(now_ms + FRAME_MS);
            }
        }
        for anim in &self.web {
            if let Some(wake_at) = anim.borrow().next_wakeup_ms(now_ms) {
                consider(wake_at);
            }
        }
        wake
    }

    /// Adopt the page realm's script animations (Leap-22).
    /// Idempotent by identity: the shell calls this before
    /// every tick with the realm's full list, and only new
    /// animations join. Returns how many were adopted.
    pub fn adopt_web_animations(&mut self, animations: &[Rc<RefCell<WebAnimation>>]) -> usize {
        // Identity set built once: the shell re-offers the full
        // list before every tick, so a linear ptr scan per
        // offered animation was quadratic in the adopted count.
        // A dropped (over-cap) animation is not inserted, so a
        // duplicate offer later in the same call drops again,
        // exactly as the scan did.
        let mut held: HashSet<*const RefCell<WebAnimation>> =
            self.web.iter().map(Rc::as_ptr).collect();
        let mut adopted = 0;
        for anim in animations {
            if held.contains(&Rc::as_ptr(anim)) {
                continue;
            }
            if self.web.len() >= MAX_ACTIVE_ANIMATIONS {
                self.dropped += 1;
                continue;
            }
            held.insert(Rc::as_ptr(anim));
            self.web.push(anim.clone());
            adopted += 1;
        }
        adopted
    }

    /// Script animations currently adopted (status counts).
    pub fn web_animation_count(&self) -> usize {
        self.web.len()
    }

    /// Reconcile retained state against the document's
    /// current computed styles at clock time `now_ms`
    /// (monotonic milliseconds; the shell's page epoch).
    /// Returns due events in generation order: cancellations
    /// and transition runs from the style diff first, then
    /// time-based start/iteration/end events.
    pub fn tick(&mut self, doc: &Document, now_ms: f64) -> Vec<AnimEvent> {
        // Script animations: finish transitions queue their
        // events into the shared state for the JS realm to
        // dispatch at its checkpoint (finish/cancel are
        // Animation-object events, not element events).
        for anim in &self.web {
            anim.borrow_mut().tick(now_ms);
        }
        let mut events: Vec<AnimEvent> = Vec::new();
        let mut seen_paths: HashSet<Vec<usize>> = HashSet::new();
        // Path -> animation-list indices seen this tick. Keyed
        // by path alone so membership tests borrow the slice
        // instead of cloning the path into a tuple key.
        let mut seen_anims: HashMap<Vec<usize>, Vec<usize>> = HashMap::new();
        // First-match indexes into the retained vectors, built
        // once per tick: the per-element linear finds below
        // made a tick quadratic in animated/snapshotted
        // elements (20k snapshots x 20k walked elements).
        // Entries are appended as new animations/snapshots are
        // pushed; existing entries never move during the walk
        // (removals happen after it), and a duplicate key keeps
        // its first position, matching `find`.
        let mut anim_index: HashMap<Vec<usize>, Vec<(usize, usize)>> = HashMap::new();
        for (pos, anim) in self.animations.iter().enumerate() {
            let slots = anim_index.entry(anim.path.clone()).or_default();
            if !slots.iter().any(|(index, _)| *index == anim.index) {
                slots.push((anim.index, pos));
            }
        }
        let mut snapshot_index: HashMap<Vec<usize>, usize> = HashMap::new();
        for (pos, (path, _)) in self.snapshots.iter().enumerate() {
            snapshot_index.entry(path.clone()).or_insert(pos);
        }

        // Collect the walk first: reconciliation mutates self
        // while the walk borrows the document.
        let mut walked: Vec<(
            Vec<usize>,
            Vec<AnimationSpec>,
            Vec<crate::css_anim::TransitionSpec>,
            Vec<(String, AnimValue)>,
        )> = Vec::new();
        walk_computed_styles(doc, &mut |path, _el, style, parent| {
            walked.push((
                path.to_vec(),
                style.animations.clone(),
                style.transitions.clone(),
                animatable_values(style, parent),
            ));
        });

        for (path, anim_specs, trans_specs, values) in walked {
            if !seen_paths.contains(path.as_slice()) {
                seen_paths.insert(path.clone());
            }
            // --- animations register / restart / pause ---
            for (index, spec) in anim_specs.iter().enumerate() {
                if spec.name.is_none() {
                    continue;
                }
                match seen_anims.get_mut(path.as_slice()) {
                    Some(seen) => {
                        if !seen.contains(&index) {
                            seen.push(index);
                        }
                    }
                    None => {
                        seen_anims.insert(path.clone(), vec![index]);
                    }
                }
                let existing_pos = anim_index
                    .get(path.as_slice())
                    .and_then(|slots| slots.iter().find(|(i, _)| *i == index))
                    .map(|(_, pos)| *pos);
                let existing = existing_pos.map(|pos| &mut self.animations[pos]);
                match existing {
                    Some(active) if spec_same_modulo_pause(&active.spec, spec) => {
                        if spec.paused && active.paused_since.is_none() {
                            active.paused_since = Some(now_ms);
                        } else if !spec.paused {
                            if let Some(since) = active.paused_since.take() {
                                active.start_ms += now_ms - since;
                            }
                        }
                        active.spec = spec.clone();
                    }
                    Some(active) => {
                        // Spec changed: the old animation is
                        // replaced (cancel if it had started
                        // and not ended), the new one starts
                        // from this tick.
                        if active.started && !active.ended {
                            events.push(AnimEvent {
                                path: path.clone(),
                                kind: AnimEventKind::AnimationCancel,
                                name: active.name(),
                                elapsed_ms: active.active_elapsed(now_ms),
                            });
                        }
                        *active = ActiveAnimation {
                            path: path.clone(),
                            index,
                            spec: spec.clone(),
                            start_ms: now_ms,
                            paused_since: spec.paused.then_some(now_ms),
                            started: false,
                            last_iteration: 0,
                            ended: false,
                        };
                    }
                    None => {
                        if self.animations.len() >= MAX_ACTIVE_ANIMATIONS {
                            self.dropped += 1;
                            continue;
                        }
                        anim_index
                            .entry(path.clone())
                            .or_default()
                            .push((index, self.animations.len()));
                        self.animations.push(ActiveAnimation {
                            path: path.clone(),
                            index,
                            spec: spec.clone(),
                            start_ms: now_ms,
                            paused_since: spec.paused.then_some(now_ms),
                            started: false,
                            last_iteration: 0,
                            ended: false,
                        });
                    }
                }
            }
            // --- transitions diff against the snapshot ---
            // Borrowed, not cloned: the diff only reads the
            // previous values (cloning the one old value a new
            // transition actually starts from), while mutating
            // the disjoint transitions/dropped fields.
            let previous = snapshot_index
                .get(path.as_slice())
                .map(|pos| &self.snapshots[*pos].1);
            if let Some(previous) = previous {
                for (property, new_value) in &values {
                    let Some(old_value) =
                        previous.iter().find(|(n, _)| n == property).map(|(_, v)| v)
                    else {
                        continue;
                    };
                    if values_equal(old_value, new_value) {
                        continue;
                    }
                    let spec = governing_transition(&trans_specs, property)
                        .filter(|s| s.duration_ms > 0.0 || s.delay_ms > 0.0);
                    let existing_pos = self
                        .transitions
                        .iter()
                        .position(|t| t.path == path && t.running.property == *property);
                    match (spec, existing_pos) {
                        (Some(spec), Some(pos)) => {
                            if values_equal(&self.transitions[pos].running.to, new_value)
                                && !self.transitions[pos].running.is_finished(now_ms)
                            {
                                // Already heading to this value
                                // (e.g. a re-tick after an
                                // unrelated change); keep it.
                                continue;
                            }
                            let old = self.transitions.remove(pos);
                            if !old.running.is_finished(now_ms) {
                                events.push(AnimEvent {
                                    path: path.clone(),
                                    kind: AnimEventKind::TransitionCancel,
                                    name: property.clone(),
                                    elapsed_ms: (now_ms
                                        - old.running.start_ms
                                        - old.running.delay_ms)
                                        .max(0.0),
                                });
                            }
                            let running =
                                old.running.interrupt(spec, new_value.clone(), now_ms, None);
                            self.transitions.push(ActiveTransition {
                                path: path.clone(),
                                running,
                                start_fired: false,
                            });
                            events.push(AnimEvent {
                                path: path.clone(),
                                kind: AnimEventKind::TransitionRun,
                                name: property.clone(),
                                elapsed_ms: 0.0,
                            });
                        }
                        (Some(spec), None) => {
                            if self.transitions.len() >= MAX_ACTIVE_TRANSITIONS {
                                self.dropped += 1;
                                continue;
                            }
                            let running = RunningTransition::new(
                                spec,
                                property,
                                old_value.clone(),
                                new_value.clone(),
                                now_ms,
                            );
                            self.transitions.push(ActiveTransition {
                                path: path.clone(),
                                running,
                                start_fired: false,
                            });
                            events.push(AnimEvent {
                                path: path.clone(),
                                kind: AnimEventKind::TransitionRun,
                                name: property.clone(),
                                elapsed_ms: 0.0,
                            });
                        }
                        (None, Some(pos)) => {
                            // Spec removed mid-flight: cancel
                            // and snap to the new base value.
                            let old = self.transitions.remove(pos);
                            if !old.running.is_finished(now_ms) {
                                events.push(AnimEvent {
                                    path: path.clone(),
                                    kind: AnimEventKind::TransitionCancel,
                                    name: property.clone(),
                                    elapsed_ms: (now_ms
                                        - old.running.start_ms
                                        - old.running.delay_ms)
                                        .max(0.0),
                                });
                            }
                        }
                        (None, None) => {}
                    }
                }
            }
            // Refresh the snapshot (bounded).
            match snapshot_index.get(path.as_slice()) {
                Some(pos) => self.snapshots[*pos].1 = values,
                None => {
                    if self.snapshots.len() < MAX_SNAPSHOT_ELEMENTS {
                        snapshot_index.insert(path.clone(), self.snapshots.len());
                        self.snapshots.push((path.clone(), values));
                    } else {
                        self.dropped += 1;
                    }
                }
            }
        }

        // --- removals: spec gone, element gone, display:none ---
        let mut kept_anims = Vec::with_capacity(self.animations.len());
        for anim in self.animations.drain(..) {
            if seen_anims
                .get(anim.path.as_slice())
                .is_some_and(|seen| seen.contains(&anim.index))
            {
                kept_anims.push(anim);
            } else if anim.started && !anim.ended {
                events.push(AnimEvent {
                    path: anim.path.clone(),
                    kind: AnimEventKind::AnimationCancel,
                    name: anim.name(),
                    elapsed_ms: anim.active_elapsed(now_ms),
                });
            }
        }
        self.animations = kept_anims;
        let mut kept_trans = Vec::with_capacity(self.transitions.len());
        for trans in self.transitions.drain(..) {
            if seen_paths.contains(&trans.path) {
                kept_trans.push(trans);
            } else if !trans.running.is_finished(now_ms) {
                events.push(AnimEvent {
                    path: trans.path.clone(),
                    kind: AnimEventKind::TransitionCancel,
                    name: trans.running.property.clone(),
                    elapsed_ms: (now_ms - trans.running.start_ms - trans.running.delay_ms).max(0.0),
                });
            }
        }
        self.transitions = kept_trans;
        self.snapshots.retain(|(p, _)| seen_paths.contains(p));

        // --- time-based animation events ---
        for anim in &mut self.animations {
            if anim.ended {
                continue;
            }
            let elapsed = anim.elapsed_at(now_ms);
            let spec = &anim.spec;
            if !anim.started && elapsed >= spec.delay_ms {
                anim.started = true;
                events.push(AnimEvent {
                    path: anim.path.clone(),
                    kind: AnimEventKind::AnimationStart,
                    name: anim.name(),
                    elapsed_ms: (-spec.delay_ms).max(0.0),
                });
            }
            if !anim.started {
                continue;
            }
            let active = elapsed - spec.delay_ms;
            let total = spec.duration_ms * spec.iteration_count;
            if spec.duration_ms > 0.0 && active < total {
                let iteration = (active / spec.duration_ms).floor() as i64;
                if iteration > anim.last_iteration {
                    // Coalesce a long stall into one event at
                    // the latest crossed boundary.
                    anim.last_iteration = iteration;
                    events.push(AnimEvent {
                        path: anim.path.clone(),
                        kind: AnimEventKind::AnimationIteration,
                        name: anim.name(),
                        elapsed_ms: iteration as f64 * spec.duration_ms,
                    });
                }
            }
            if active >= total {
                anim.ended = true;
                events.push(AnimEvent {
                    path: anim.path.clone(),
                    kind: AnimEventKind::AnimationEnd,
                    name: anim.name(),
                    elapsed_ms: total.max(0.0),
                });
            }
        }

        // --- time-based transition events; retire finished ---
        let mut kept = Vec::with_capacity(self.transitions.len());
        for mut trans in self.transitions.drain(..) {
            let running = &trans.running;
            if !trans.start_fired && now_ms >= running.start_ms + running.delay_ms {
                trans.start_fired = true;
                events.push(AnimEvent {
                    path: trans.path.clone(),
                    kind: AnimEventKind::TransitionStart,
                    name: running.property.clone(),
                    elapsed_ms: (-running.delay_ms).max(0.0),
                });
            }
            if running.is_finished(now_ms) {
                if trans.start_fired {
                    events.push(AnimEvent {
                        path: trans.path.clone(),
                        kind: AnimEventKind::TransitionEnd,
                        name: running.property.clone(),
                        elapsed_ms: running.duration_ms * running.shortening_factor,
                    });
                }
                // Finished: the base value already equals the
                // target, so layout needs no override; retire.
            } else {
                kept.push(trans);
            }
        }
        self.transitions = kept;
        events
    }

    /// Sampled animated values for one element at `now_ms`:
    /// animations in list order (later wins per property),
    /// then transitions above them. `base`/`parent` are the
    /// element's non-animated computed style and its parent's,
    /// supplying keyframe endpoint synthesis.
    pub fn overrides(
        &self,
        doc: &Document,
        path: &[usize],
        base: &ComputedStyle,
        parent: &ComputedStyle,
        now_ms: f64,
    ) -> Vec<(String, AnimValue)> {
        let mut out: Vec<(String, AnimValue)> = Vec::new();
        fn merge_into(out: &mut Vec<(String, AnimValue)>, property: String, value: AnimValue) {
            if let Some(slot) = out.iter_mut().find(|(n, _)| *n == property) {
                slot.1 = value;
            } else {
                out.push((property, value));
            }
        }
        let mut mine: Vec<&ActiveAnimation> =
            self.animations.iter().filter(|a| a.path == path).collect();
        let web_mine: Vec<&Rc<RefCell<WebAnimation>>> = self
            .web
            .iter()
            .filter(|a| {
                a.borrow()
                    .effect
                    .as_ref()
                    .and_then(|e| e.borrow().target.clone())
                    .as_deref()
                    == Some(path)
            })
            .collect();
        if !mine.is_empty() || !web_mine.is_empty() {
            mine.sort_by_key(|a| a.index);
            let base_strings: Vec<(String, String)> = animatable_values(base, parent)
                .into_iter()
                .map(|(n, v)| (n, v.to_css()))
                .collect();
            for anim in mine {
                let Some(name) = anim.spec.name.as_deref() else {
                    continue;
                };
                // Later sheets win for duplicate @keyframes
                // names, as in the cascade.
                let rule = doc
                    .stylesheets
                    .iter()
                    .rev()
                    .find_map(|sheet| find_keyframes(&sheet.keyframes, name));
                let Some(rule) = rule else {
                    continue;
                };
                // The runtime owns pause (start_ms shifting);
                // the stateless sampler must not re-apply its
                // hold-at-start paused model on top.
                let mut spec = anim.spec.clone();
                spec.paused = false;
                let (_phase, sampled) =
                    sample_animation(&spec, rule, anim.elapsed_at(now_ms), &base_strings, None);
                for (property, value) in sampled {
                    merge_into(&mut out, property, value);
                }
            }
            // Script animations composite above CSS
            // animations and below CSS transitions (cascade
            // order); later-created wins per property. Their
            // underlying value (missing-endpoint synthesis,
            // composite add) is the base with CSS animations
            // already applied.
            if !web_mine.is_empty() {
                let mut web_base = base_strings.clone();
                for (property, value) in out.clone() {
                    if let Some(slot) = web_base.iter_mut().find(|(n, _)| *n == property) {
                        slot.1 = value.to_css();
                    } else {
                        web_base.push((property, value.to_css()));
                    }
                }
                for anim in web_mine {
                    for (property, value) in anim.borrow().sample(now_ms, &web_base) {
                        merge_into(&mut out, property, value);
                    }
                }
            }
        }
        for trans in self.transitions.iter().filter(|t| t.path == path) {
            merge_into(
                &mut out,
                trans.running.property.clone(),
                trans.running.value_at(now_ms, None),
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        approx_measure, layout_document_animated, parse_html, FormState, Paint, ScrollState,
    };

    fn doc(html: &str) -> Document {
        parse_html(html, "https://example.com/")
    }

    fn kinds(events: &[AnimEvent]) -> Vec<&'static str> {
        events.iter().map(|e| e.kind.event_type()).collect()
    }

    fn fill_widths(layout: &crate::engine::Layout) -> Vec<(f32, crate::engine::CssColor)> {
        layout
            .items
            .iter()
            .filter_map(|p| match p {
                Paint::Fill { w, color, .. } => Some((*w, *color)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn animation_registers_starts_iterates_ends() {
        let d = doc(
            "<style>@keyframes fade { from { opacity: 0 } to { opacity: 1 } } \
             div { animation: fade 1s linear 2; }</style><div>hi</div>",
        );
        let mut rt = AnimationRuntime::new();
        let events = rt.tick(&d, 0.0);
        assert_eq!(kinds(&events), ["animationstart"]);
        assert_eq!(events[0].name, "fade");
        assert_eq!(events[0].elapsed_ms, 0.0);
        assert!(rt.has_active(0.0));
        // Mid first iteration: no events.
        assert!(rt.tick(&d, 500.0).is_empty());
        // Crossing into iteration 2.
        let events = rt.tick(&d, 1000.0);
        assert_eq!(kinds(&events), ["animationiteration"]);
        assert_eq!(events[0].elapsed_ms, 1000.0);
        // End after 2 iterations.
        let events = rt.tick(&d, 2000.0);
        assert_eq!(kinds(&events), ["animationend"]);
        assert_eq!(events[0].elapsed_ms, 2000.0);
        assert!(!rt.has_active(2000.0));
        // Ended animations stay registered (fill) but silent.
        assert!(rt.tick(&d, 3000.0).is_empty());
    }

    #[test]
    fn delay_fill_backwards_and_negative_delay() {
        let d = doc(
            "<style>@keyframes grow { from { width: 30px } to { width: 130px } } \
             div { width: 50px; height: 10px; background: rgb(255,0,0); \
                   animation: grow 1s linear 500ms backwards; }</style><div></div>",
        );
        let mut rt = AnimationRuntime::new();
        // During delay: no start event yet, wake at delay end,
        // fill backwards shows the from value.
        assert!(rt.tick(&d, 0.0).is_empty());
        assert_eq!(rt.next_wakeup_ms(0.0), Some(500.0));
        let layout = layout_document_animated(
            &d,
            800.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            &ScrollState::default(),
            &rt,
            0.0,
        );
        assert!(
            fill_widths(&layout)
                .iter()
                .any(|(w, _)| (*w - 30.0).abs() < 0.5),
            "fill backwards width: {:?}",
            fill_widths(&layout)
        );
        let events = rt.tick(&d, 500.0);
        assert_eq!(kinds(&events), ["animationstart"]);

        // Negative delay: starts partway, elapsedTime counts it.
        let d2 = doc(
            "<style>@keyframes grow { from { width: 30px } to { width: 130px } } \
             div { width: 50px; height: 10px; background: rgb(255,0,0); \
                   animation: grow 1s linear -250ms; }</style><div></div>",
        );
        let mut rt2 = AnimationRuntime::new();
        let events = rt2.tick(&d2, 0.0);
        assert_eq!(kinds(&events), ["animationstart"]);
        assert_eq!(events[0].elapsed_ms, 250.0);
        let layout = layout_document_animated(
            &d2,
            800.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            &ScrollState::default(),
            &rt2,
            0.0,
        );
        assert!(
            fill_widths(&layout)
                .iter()
                .any(|(w, _)| (*w - 55.0).abs() < 0.5),
            "negative delay width: {:?}",
            fill_widths(&layout)
        );
    }

    #[test]
    fn sampled_values_drive_layout_and_paint() {
        let d = doc(
            "<style>@keyframes slide { from { width: 20px; background-color: rgb(0,0,0) } \
             to { width: 220px; background-color: rgb(255,255,255) } } \
             div { height: 12px; animation: slide 2s linear infinite alternate; }</style>\
             <div></div>",
        );
        let mut rt = AnimationRuntime::new();
        rt.tick(&d, 0.0);
        let at = |rt: &AnimationRuntime, now: f64| {
            layout_document_animated(
                &d,
                800.0,
                600.0,
                1.0,
                &approx_measure,
                &FormState::default(),
                &ScrollState::default(),
                rt,
                now,
            )
        };
        let mid = at(&rt, 1000.0);
        let (w, color) = fill_widths(&mid)
            .into_iter()
            .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap())
            .unwrap();
        assert!((w - 120.0).abs() < 1.0, "mid width {w}");
        assert!((color.r as i32 - 128).abs() <= 2, "mid color {color:?}");
        // Alternate direction: second iteration runs backwards.
        rt.tick(&d, 3000.0);
        let back = at(&rt, 3000.0);
        let (w2, _) = fill_widths(&back)
            .into_iter()
            .max_by(|a, b| a.0.partial_cmp(&b.0).unwrap())
            .unwrap();
        assert!((w2 - 120.0).abs() < 1.0, "alternate width {w2}");
        assert!(rt.has_active(3000.0), "infinite stays active");
    }

    #[test]
    fn pause_freezes_and_resume_continues() {
        let html = |paused: bool| {
            format!(
                "<style>@keyframes grow {{ from {{ width: 0px }} to {{ width: 100px }} }} \
                 div {{ height: 10px; background: rgb(0,0,255); \
                        animation: grow 1s linear {}; }}</style><div></div>",
                if paused { "paused" } else { "running" }
            )
        };
        let mut rt = AnimationRuntime::new();
        rt.tick(&doc(&html(false)), 0.0);
        // Pause at 400ms; time passes; value frozen at 40px.
        let paused_doc = doc(&html(true));
        assert!(rt.tick(&paused_doc, 400.0).is_empty());
        assert!(!rt.has_active(900.0), "paused needs no frames");
        let layout = layout_document_animated(
            &paused_doc,
            800.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            &ScrollState::default(),
            &rt,
            900.0,
        );
        assert!(
            fill_widths(&layout)
                .iter()
                .any(|(w, _)| (*w - 40.0).abs() < 0.5),
            "frozen width: {:?}",
            fill_widths(&layout)
        );
        // Resume at 900: ends at 1500, not 1000.
        let running_doc = doc(&html(false));
        rt.tick(&running_doc, 900.0);
        assert!(rt.tick(&running_doc, 1400.0).is_empty());
        let events = rt.tick(&running_doc, 1500.0);
        assert_eq!(kinds(&events), ["animationend"]);
    }

    #[test]
    fn spec_change_restarts_and_removal_cancels() {
        let mut rt = AnimationRuntime::new();
        let d1 = doc(
            "<style>@keyframes a { from { opacity: 0 } to { opacity: 1 } } \
             div { animation: a 1s linear; }</style><div>x</div>",
        );
        rt.tick(&d1, 0.0);
        // Duration change restarts: cancel + fresh start.
        let d2 = doc(
            "<style>@keyframes a { from { opacity: 0 } to { opacity: 1 } } \
             div { animation: a 2s linear; }</style><div>x</div>",
        );
        let events = rt.tick(&d2, 100.0);
        assert_eq!(kinds(&events), ["animationcancel", "animationstart"]);
        // Removing the animation cancels the restarted one.
        let d3 = doc("<div>x</div>");
        let events = rt.tick(&d3, 200.0);
        assert_eq!(kinds(&events), ["animationcancel"]);
        assert!(!rt.has_active(200.0));
    }

    #[test]
    fn transition_triggers_on_style_change_and_interpolates() {
        let page = |w: u32| {
            doc(&format!(
                "<style>div {{ width: {w}px; height: 10px; background: rgb(0,128,0); \
                 transition: width 1s linear; }}</style><div></div>"
            ))
        };
        let mut rt = AnimationRuntime::new();
        // First tick snapshots only: no transition on load.
        assert!(rt.tick(&page(100), 0.0).is_empty());
        let events = rt.tick(&page(300), 100.0);
        assert_eq!(kinds(&events), ["transitionrun", "transitionstart"]);
        assert_eq!(events[0].name, "width");
        // Halfway: 200px painted.
        let layout = layout_document_animated(
            &page(300),
            800.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            &ScrollState::default(),
            &rt,
            600.0,
        );
        assert!(
            fill_widths(&layout)
                .iter()
                .any(|(w, _)| (*w - 200.0).abs() < 1.0),
            "transition mid width: {:?}",
            fill_widths(&layout)
        );
        let events = rt.tick(&page(300), 1100.0);
        assert_eq!(kinds(&events), ["transitionend"]);
        assert_eq!(events[0].elapsed_ms, 1000.0);
        assert!(!rt.has_active(1100.0));
    }

    #[test]
    fn transition_reversal_shortens_and_spec_removal_cancels() {
        let page = |w: u32, trans: bool| {
            doc(&format!(
                "<style>div {{ width: {w}px; height: 10px; background: rgb(0,128,0); {} }}</style><div></div>",
                if trans { "transition: width 1s linear;" } else { "" }
            ))
        };
        let mut rt = AnimationRuntime::new();
        rt.tick(&page(0, true), 0.0);
        rt.tick(&page(100, true), 0.0);
        // Reverse at halfway: cancel + run/start, shortened to
        // ~500ms, so it ends near t=1000 not t=1500.
        let events = rt.tick(&page(0, true), 500.0);
        assert_eq!(
            kinds(&events),
            ["transitioncancel", "transitionrun", "transitionstart"]
        );
        let events = rt.tick(&page(0, true), 1000.0);
        assert_eq!(kinds(&events), ["transitionend"]);
        assert!(events[0].elapsed_ms < 600.0, "shortened: {events:?}");

        // Removing the transition spec mid-flight cancels.
        let mut rt2 = AnimationRuntime::new();
        rt2.tick(&page(0, true), 0.0);
        rt2.tick(&page(100, true), 0.0);
        let events = rt2.tick(&page(200, false), 300.0);
        assert_eq!(kinds(&events), ["transitioncancel"]);
        assert!(!rt2.has_active(300.0));
    }

    #[test]
    fn events_dispatch_into_js_and_handler_transition_chains() {
        // Full shell chain: tick -> dispatch animation events
        // into the retained realm -> handler adds a class ->
        // next tick starts the transition -> layout paints
        // the interpolated width; transitionend handler logs.
        use crate::js::{
            dispatch_page_event_detailed, run_document_scripts_with_runtime, EventDetailValue,
        };
        let mut d = doc(
            "<style>@keyframes slide { from { left: 0px } to { left: 10px } }              #box { position: relative; width: 20px; height: 10px;                     background: rgb(0,0,0); animation: slide 1s linear; }              #grow { width: 100px; height: 10px; background: rgb(255,0,0);                      transition: width 1s linear; }              #grow.wide { width: 300px; }</style>             <div id=\"box\"></div><div id=\"grow\"></div><div id=\"log\"></div>             <script>var log = [];             document.getElementById('box').addEventListener('animationend', function (e) {               log.push('end:' + e.animationName + ':' + e.elapsedTime);               document.getElementById('grow').classList.add('wide');               document.getElementById('log').textContent = log.join(',');             });             document.getElementById('grow').addEventListener('transitionend', function (e) {               log.push('tend:' + e.propertyName + ':' + e.elapsedTime);               document.getElementById('log').textContent = log.join(',');             });</script>",
        );
        let (_report, mut runtime) = run_document_scripts_with_runtime(&mut d);
        let mut rt = AnimationRuntime::new();
        let mut dispatch =
            |d: &mut Document, runtime: crate::js::PageRuntime, events: Vec<AnimEvent>| {
                let mut runtime = runtime;
                for event in events {
                    let (name_field, name) = if event.kind.is_animation() {
                        ("animationName", event.name.clone())
                    } else {
                        ("propertyName", event.name.clone())
                    };
                    let (_outcome, next) = dispatch_page_event_detailed(
                        d,
                        runtime,
                        Some(&event.path),
                        event.kind.event_type(),
                        None,
                        None,
                        &[
                            (name_field.to_string(), EventDetailValue::Str(name)),
                            (
                                "elapsedTime".to_string(),
                                EventDetailValue::Num(event.elapsed_ms / 1000.0),
                            ),
                            (
                                "pseudoElement".to_string(),
                                EventDetailValue::Str(String::new()),
                            ),
                        ],
                    );
                    runtime = next;
                }
                runtime
            };
        let events = rt.tick(&d, 0.0);
        runtime = dispatch(&mut d, runtime, events);
        // Animation ends at t=1000; handler adds .wide.
        let events = rt.tick(&d, 1000.0);
        assert_eq!(kinds(&events), ["animationend"]);
        runtime = dispatch(&mut d, runtime, events);
        assert!(
            d.root.text_content().contains("end:slide:1"),
            "log after animationend: {}",
            d.root.text_content()
        );
        // Next tick sees the class change: transition runs.
        let events = rt.tick(&d, 1000.0);
        assert_eq!(kinds(&events), ["transitionrun", "transitionstart"]);
        runtime = dispatch(&mut d, runtime, events);
        // Halfway the painted width is 200px.
        let layout = layout_document_animated(
            &d,
            800.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            &ScrollState::default(),
            &rt,
            1500.0,
        );
        assert!(
            fill_widths(&layout)
                .iter()
                .any(|(w, _)| (*w - 200.0).abs() < 1.0),
            "chained transition mid width: {:?}",
            fill_widths(&layout)
        );
        let events = rt.tick(&d, 2000.0);
        assert_eq!(kinds(&events), ["transitionend"]);
        let _ = dispatch(&mut d, runtime, events);
        assert!(
            d.root.text_content().contains("tend:width:1"),
            "log after transitionend: {}",
            d.root.text_content()
        );
    }

    #[test]
    fn transition_wins_over_animation_and_all_shorthand() {
        // `transition: all` + margin shorthand parent matching,
        // and a transition overriding an animation on opacity.
        let page = |margin: u32, opacity: &str| {
            doc(&format!(
                "<style>@keyframes pulse {{ from {{ opacity: 0 }} to {{ opacity: 0 }} }} \
                 div {{ margin-left: {margin}px; width: 40px; height: 10px; \
                        background: rgb(255,0,0); opacity: {opacity}; \
                        animation: pulse 10s linear infinite; \
                        transition: all 1s linear, margin 2s linear; }}</style><div></div>"
            ))
        };
        let mut rt = AnimationRuntime::new();
        rt.tick(&page(0, "1"), 0.0);
        let events = rt.tick(&page(80, "0.5"), 0.0);
        let names: Vec<&str> = events
            .iter()
            .filter(|e| e.kind == AnimEventKind::TransitionRun)
            .map(|e| e.name.as_str())
            .collect();
        assert!(names.contains(&"margin-left"), "runs: {names:?}");
        assert!(names.contains(&"opacity"), "runs: {names:?}");
        // At t=500 the opacity transition (1 -> 0.5) is at
        // 0.75 even though the animation holds opacity 0:
        // transitions sit above animations.
        let layout = layout_document_animated(
            &page(80, "0.5"),
            800.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            &ScrollState::default(),
            &rt,
            500.0,
        );
        let (_, color) = fill_widths(&layout)
            .into_iter()
            .find(|(w, _)| (*w - 40.0).abs() < 0.5)
            .expect("div fill");
        assert!(
            (color.a as i32 - 191).abs() <= 3,
            "transition-over-animation alpha: {color:?}"
        );
    }

    #[test]
    fn web_animations_adopt_sample_and_finish() {
        use crate::web_anim::{
            Composite, EffectTiming, IterationComposite, KeyframeEffectModel, RawKeyframe,
            ReplaceState, WebAnimEvent,
        };
        // CSS animation holds width 40px; the script animation
        // grows 40 -> 240 and must composite above it.
        let d = doc(
            "<style>@keyframes hold { from { width: 40px } to { width: 40px } } \
             div { height: 12px; background: rgb(255,0,0); \
                   animation: hold 10s linear infinite; }</style><div id=\"x\"></div>",
        );
        // Find the div path the way layout sees it.
        let mut div_path = None;
        walk_computed_styles(&d, &mut |path, el, _style, _parent| {
            if el.attr("id") == Some("x") {
                div_path = Some(path.to_vec());
            }
        });
        let div_path = div_path.expect("div path");
        let effect = KeyframeEffectModel::new(
            Some(div_path),
            vec![RawKeyframe {
                offset: None,
                easing: None,
                composite: None,
                declarations: vec![("width".into(), "240px".into())],
            }],
            EffectTiming {
                duration_ms: Some(1000.0),
                fill: crate::css_anim::FillMode::Forwards,
                ..EffectTiming::default()
            },
            Composite::Replace,
            IterationComposite::Replace,
        )
        .unwrap();
        let anim = Rc::new(RefCell::new(WebAnimation::new(1, effect, 0.0)));
        let mut rt = AnimationRuntime::new();
        // Duplicate offer within one call adopts once.
        assert_eq!(rt.adopt_web_animations(&[anim.clone(), anim.clone()]), 1);
        assert_eq!(rt.adopt_web_animations(&[anim.clone()]), 0); // idempotent
        rt.tick(&d, 0.0);
        assert!(rt.has_active(0.0));
        assert_eq!(rt.active_counts(0.0).0, 2); // CSS + script
        let layout = layout_document_animated(
            &d,
            800.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            &ScrollState::default(),
            &rt,
            500.0,
        );
        // Midpoint: base 40 (CSS hold) -> 240 script target.
        assert!(
            fill_widths(&layout)
                .iter()
                .any(|(w, _)| (*w - 140.0).abs() < 0.5),
            "web animation midpoint width: {:?}",
            fill_widths(&layout)
        );
        // Finish: event queues into the shared state and the
        // replaceable animation auto-removes, so the CSS hold
        // value paints again.
        rt.tick(&d, 1000.0);
        assert_eq!(anim.borrow().events, vec![WebAnimEvent::Finish]);
        assert_eq!(anim.borrow().replace_state, ReplaceState::Removed);
        let layout = layout_document_animated(
            &d,
            800.0,
            600.0,
            1.0,
            &approx_measure,
            &FormState::default(),
            &ScrollState::default(),
            &rt,
            1000.0,
        );
        assert!(
            fill_widths(&layout)
                .iter()
                .any(|(w, _)| (*w - 40.0).abs() < 0.5),
            "auto-removed width: {:?}",
            fill_widths(&layout)
        );
    }

    #[test]
    fn chief1441_indexed_tick_many_elements_and_removal() {
        // 300 animated elements: registration, a quiet re-tick
        // (indexed lookup hits), then removal of half of them
        // cancels exactly those (seen-set membership).
        let mut html = String::from(
            "<style>@keyframes fade { from { opacity: 0 } to { opacity: 1 } } \
             div { animation: fade 10s linear; }</style>",
        );
        for _ in 0..300 {
            html.push_str("<div>x</div>");
        }
        let d = doc(&html);
        let mut rt = AnimationRuntime::new();
        let events = rt.tick(&d, 0.0);
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind.event_type() == "animationstart")
                .count(),
            300
        );
        assert!(rt.tick(&d, 100.0).is_empty());
        let mut html2 = String::from(
            "<style>@keyframes fade { from { opacity: 0 } to { opacity: 1 } } \
             div { animation: fade 10s linear; }</style>",
        );
        for _ in 0..150 {
            html2.push_str("<div>x</div>");
        }
        let events = rt.tick(&doc(&html2), 200.0);
        assert_eq!(
            events
                .iter()
                .filter(|e| e.kind.event_type() == "animationcancel")
                .count(),
            150
        );
    }
}
