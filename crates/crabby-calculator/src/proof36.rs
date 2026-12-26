//! Proof/depth round 36: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Theme: the scale that came from three samples —
//! `integrate` set its tolerance from f(lo), f(mid), f(hi)
//! alone, so an integrand whose root samples all sit on
//! zeros (abs(sin(2x)) on [0, pi]) got a near-zero scale
//! and exhausted its budget refusing, while a narrow bump
//! between the root samples (a Gaussian of width 0.001)
//! had both delta and scale zero and was accepted as
//! exactly 0. `arc_length` likewise set its tolerance
//! from the endpoint chord, which understates a wiggly
//! arc by orders of magnitude. And an inflection sitting
//! exactly on a grid point was reported twice, once by
//! the exact-zero scan and once by the sign-change scan.

#![cfg(test)]

use crate::graph::{arc_length, average_value, find_inflections, integrate};

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}

fn abs_close(got: f64, want: f64, tol: f64, what: &str) {
    assert!(
        (got - want).abs() <= tol,
        "{what}: got {got:e}, want {want:e} (abs tol {tol:e})"
    );
}

// abs(sin(kx)) on [0, pi] integrates to 2 for every
// positive integer k, but for even k the three root
// samples f(0), f(pi/2), f(pi) are all zero, so the
// tolerance scale collapsed to ~1e-16 and adaptive
// Simpson subdivided against an unreachable eps until
// the budget ran out and the integral refused. Odd k
// (midpoint sample 1) worked. Guard: odd k still works.
#[test]
fn proof36_integrate_root_samples_on_zeros() {
    for k in [2, 4, 6, 10] {
        rel_close(
            integrate(&format!("abs(sin({k}*x))"), 0.0, std::f64::consts::PI).unwrap(),
            2.0,
            1e-12,
            "int abs(sin(kx)) even k",
        );
    }
    rel_close(
        average_value("abs(sin(2*x))", 0.0, std::f64::consts::PI).unwrap(),
        2.0 / std::f64::consts::PI,
        1e-12,
        "avg abs(sin(2x))",
    );
    // Guard.
    rel_close(
        integrate("abs(sin(3*x))", 0.0, std::f64::consts::PI).unwrap(),
        2.0,
        1e-12,
        "int abs(sin(3x)) guard",
    );
}

// A Gaussian bump narrower than the root-sample spacing
// is invisible at lo/mid/hi: at width 0.02 and 0.01 the
// subdivision eventually found the bump but the scale
// (from root samples ~1e-121) made eps unreachable, so
// the integral refused; at width 0.001 and 0.0001 the
// first Simpson delta was exactly zero and the bump was
// accepted as an integral of -0.0. A dip in a constant
// (1 - bump) read exactly 1. The extrema finder, which
// scans a grid, sees these bumps fine; the integral
// must not contradict it.
#[test]
fn proof36_integrate_narrow_bump() {
    for (w, want) in [
        ("0.02", 0.035_449_077_018_110_32),
        ("0.01", 0.017_724_538_509_055_16),
        ("0.001", 0.001_772_453_850_905_516),
        ("0.0001", 0.000_177_245_385_090_551_6),
    ] {
        rel_close(
            integrate(&format!("exp(-((x-0.3333)/{w})^2)"), 0.0, 1.0).unwrap(),
            want,
            1e-11,
            "int narrow gaussian",
        );
    }
    rel_close(
        integrate("1-exp(-((x-0.3333)/0.001)^2)", 0.0, 1.0).unwrap(),
        1.0 - 0.001_772_453_850_905_516,
        1e-12,
        "int narrow dip",
    );
    rel_close(
        integrate("exp(-((x-0.3333)/0.001)^2)+x", 0.0, 1.0).unwrap(),
        0.5 + 0.001_772_453_850_905_516,
        1e-12,
        "int bump on slope",
    );
    rel_close(
        average_value("exp(-((x-0.7)/0.001)^2)", 0.0, 1.0).unwrap(),
        0.001_772_453_850_905_516,
        1e-11,
        "avg narrow gaussian",
    );
}

// The bump at other amplitudes: scale must follow the
// bump, not the (zero) root samples, at 1e3 and 1e-6.
#[test]
fn proof36_integrate_narrow_bump_scaled() {
    rel_close(
        integrate("1000*exp(-((x-0.3333)/0.001)^2)", 0.0, 1.0).unwrap(),
        1.772_453_850_905_516,
        1e-11,
        "int scaled-up bump",
    );
    rel_close(
        integrate("0.000001*exp(-((x-0.3333)/0.001)^2)", 0.0, 1.0).unwrap(),
        1.772_453_850_905_516e-9,
        1e-11,
        "int scaled-down bump",
    );
}

// Arc length tolerance came from the endpoint chord:
// sin(100x) on [0, 1] has chord ~1.1 but arc ~63.5, so
// the density tolerance was ~60x too tight and the
// budget ran out (refused); abs(sin(10x)) on [0, pi]
// has chord pi but arc ~20.4 and likewise refused. A
// width-0.0001 Gaussian peak was stepped over entirely
// and its arc read exactly 1 (the flat chord) instead
// of ~3. Guard: a plain sine arc keeps its accuracy.
#[test]
fn proof36_arc_length_chord_scale() {
    rel_close(
        arc_length("sin(100*x)", 0.0, 1.0).unwrap(),
        63.514_378_945_061_86,
        1e-10,
        "arc sin(100x)",
    );
    rel_close(
        arc_length("abs(sin(10*x))", 0.0, std::f64::consts::PI).unwrap(),
        20.418_521_839_629_14,
        1e-10,
        "arc abs(sin(10x))",
    );
    rel_close(
        arc_length("exp(-((x-0.3333)/0.0001)^2)", 0.0, 1.0).unwrap(),
        2.999_326_078_785_126_3,
        1e-10,
        "arc narrow peak",
    );
    rel_close(
        arc_length("1-exp(-((x-0.3333)/0.0001)^2)", 0.0, 1.0).unwrap(),
        2.999_326_078_785_126_3,
        1e-10,
        "arc narrow dip",
    );
    rel_close(
        arc_length("1000*exp(-((x-0.3333)/0.0001)^2)", 0.0, 1.0).unwrap(),
        2000.999_138_861_374,
        1e-10,
        "arc scaled narrow peak",
    );
    // Guard.
    rel_close(
        arc_length("sin(x)", 0.0, std::f64::consts::PI).unwrap(),
        3.820_197_789_027_712,
        1e-11,
        "arc sin guard",
    );
}

// An inflection exactly on a grid point was counted
// twice: the exact-zero scan pushed it, and the
// sign-change scan (which excludes zero grid values,
// so it sees a sign change across the gap) pushed it
// again; the dedup only compared against the last
// pushed point, which by then was a different
// inflection. sin(x) on [-10, 10] reported 0.0 twice
// (8 points for 7 inflections) and cbrt(x)+cbrt(x-0.5)
// reported 0.25 twice. Guard: inflections at grid
// points where f'' does not exist are still found once.
#[test]
fn proof36_inflections_no_duplicates() {
    let pts = find_inflections("sin(x)", -10.0, 10.0);
    assert_eq!(pts.len(), 7, "sin inflections: {pts:?}");
    for (i, (x, _)) in pts.iter().enumerate() {
        abs_close(
            *x,
            (i as f64 - 3.0) * std::f64::consts::PI,
            1e-9,
            "sin inflection x",
        );
    }
    let pts = find_inflections("cbrt(x)+cbrt(x-0.5)", -1.0, 1.0);
    assert_eq!(pts.len(), 3, "cbrt sum inflections: {pts:?}");
    abs_close(pts[0].0, 0.0, 1e-9, "cbrt sum inflection 0");
    abs_close(pts[1].0, 0.25, 1e-9, "cbrt sum inflection 1");
    abs_close(pts[2].0, 0.5, 1e-9, "cbrt sum inflection 2");
    // Guard.
    let pts = find_inflections("cbrt(x-0.3)+cbrt(x-0.7)", 0.0, 1.0);
    assert_eq!(pts.len(), 3, "cbrt pair inflections: {pts:?}");
}
