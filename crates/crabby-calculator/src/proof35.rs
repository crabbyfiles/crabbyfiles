//! Proof/depth round 35: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Theme: the second singularity, and the point where the
//! second derivative does not exist — where handling one
//! singularity masked another, concavity flipped across a
//! point the f'' grid could not evaluate, and a polyline
//! chord stepped over a cusp dip it never sampled.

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

// Two integrable singularities in one interval: proof34
// split at the first interior singularity it found, but
// the half still containing the second went down the
// endpoint (tanh-sinh) route, which cannot see an
// interior singularity and refused the whole integral.
// Same when both endpoints and an interior point are
// singular at once. Guards: a pole among the
// singularities still refuses (no principal-value fake).
#[test]
fn proof35_integrate_two_singularities() {
    rel_close(
        integrate("1/sqrt(abs(x-0.3))+1/sqrt(abs(x-0.7))", 0.0, 1.0).unwrap(),
        5.537_530_336_156_967,
        1e-12,
        "int two interior sqrt singularities",
    );
    rel_close(
        integrate("1/sqrt(x*(1-x))+1/sqrt(abs(x-0.3))", 0.0, 1.0).unwrap(),
        5.910_357_821_668_277,
        1e-12,
        "int both endpoints + interior",
    );
    rel_close(
        integrate("1/sqrt(x)+1/sqrt(1-x)+1/sqrt(abs(x-0.5))", 0.0, 1.0).unwrap(),
        6.828_427_124_746_19,
        1e-12,
        "int endpoint, endpoint, interior",
    );
    rel_close(
        average_value("1/sqrt(abs(x-0.3))+1/sqrt(abs(x-0.7))", 0.0, 1.0).unwrap(),
        5.537_530_336_156_967,
        1e-12,
        "avg two interior sqrt singularities",
    );
    // Guards: divergent members poison the sum honestly.
    assert!(integrate("1/sqrt(abs(x-0.3))+1/abs(x-0.7)", 0.0, 1.0).is_none());
    assert!(integrate("1/abs(x-0.3)+1/abs(x-0.7)", 0.0, 1.0).is_none());
    assert!(integrate("1/sqrt(x)+1/(1-x)", 0.0, 1.0).is_none());
}

// Log singularities in combination: a log singularity
// has no power model (alpha ~ 0), so the tanh-sinh
// failure left nothing to split on and the integral
// refused, even though each log alone integrates fine.
#[test]
fn proof35_integrate_two_log_singularities() {
    rel_close(
        integrate("ln(abs(x-0.3))+ln(x)", 0.0, 1.0).unwrap(),
        -2.610_864_302_054_893_5,
        1e-12,
        "int ln interior + ln endpoint",
    );
    rel_close(
        integrate("ln(abs(x-0.3))+ln(abs(x-0.7))", 0.0, 1.0).unwrap(),
        -3.221_728_604_109_787,
        1e-12,
        "int two interior ln singularities",
    );
    rel_close(
        integrate("ln(x)+ln(1-x)+ln(abs(x-0.5))", 0.0, 1.0).unwrap(),
        -3.693_147_180_559_945_4,
        1e-12,
        "int ln both endpoints + interior",
    );
    // Guard: log plus pole refuses.
    assert!(integrate("ln(abs(x-0.3))+1/abs(x-0.7)", 0.0, 1.0).is_none());
}

// Inflection where f'' does not exist: cbrt(x) flips
// concavity at 0, x*abs(x) has f'' jumping -2 to +2
// there, |x|^1.5*sign(x) and x*sqrt(abs(x)) likewise.
// The f'' grid has a None exactly at the flip point
// (proof34 made the second derivative refuse there), so
// the sign-change scan stepped over it and reported no
// inflection. Guards: concavity that does not flip
// (abs, sqrt(abs), cbrt^2, x^4) and a pole (1/x, where
// f'' also flips sign) stay out.
#[test]
fn proof35_inflection_at_cusp() {
    for (expr, want_x) in [
        ("cbrt(x)", 0.0),
        ("cbrt(x-0.3)", 0.3),
        ("2*cbrt(x-0.3)+1", 0.3),
        ("x*abs(x)", 0.0),
        ("(x-0.3)*abs(x-0.3)", 0.3),
        ("abs(x)^1.5*sign(x)", 0.0),
        ("x*sqrt(abs(x))", 0.0),
    ] {
        let pts = find_inflections(expr, -1.0, 1.0);
        assert_eq!(pts.len(), 1, "{expr} inflections: {pts:?}");
        abs_close(pts[0].0, want_x, 1e-9, "inflection x");
    }
    // y at the cbrt inflection is the function value there.
    let pts = find_inflections("2*cbrt(x-0.3)+1", -1.0, 1.0);
    abs_close(pts[0].1, 1.0, 1e-3, "inflection y");
    for expr in [
        "abs(x)",
        "sqrt(abs(x))",
        "cbrt(x)^2",
        "x^4",
        "1/x",
        "exp(x)",
    ] {
        assert!(
            find_inflections(expr, -1.0, 1.0).is_empty(),
            "{expr} must have no inflection"
        );
    }
}

// Arc length across an interior cusp: the polyline
// acceptance compared the two half-chords against the
// whole chord, but when the segment midpoint sits on
// one side of the dip both sums step over it alike, so
// sqrt(abs(x-0.3)) read 4.8e-7 relative low and the
// 1e6-scaled cusp 8% low (the tolerance scales with the
// coarse chord, the missed dip with the cusp height).
// A midpoint below both endpoints (or above both) is a
// dip/peak the chord cannot price; the segment must
// split at the extremum itself. Guards: endpoint cusp
// and kink arcs keep their accuracy.
#[test]
fn proof35_arc_length_interior_cusp() {
    rel_close(
        arc_length("sqrt(abs(x-0.3))", 0.0, 1.0).unwrap(),
        1.780_300_564_795_257_6,
        1e-11,
        "arc sqrt|x-0.3|",
    );
    rel_close(
        arc_length("-sqrt(abs(x-0.3))", 0.0, 1.0).unwrap(),
        1.780_300_564_795_257_6,
        1e-11,
        "arc -sqrt|x-0.3|",
    );
    rel_close(
        arc_length("1-sqrt(abs(x-0.3))", 0.0, 1.0).unwrap(),
        1.780_300_564_795_257_6,
        1e-11,
        "arc peak cusp",
    );
    rel_close(
        arc_length("1000000*sqrt(abs(x-0.3))", 0.0, 1.0).unwrap(),
        1_384_382.584_039_737_8,
        1e-9,
        "arc scaled cusp",
    );
    rel_close(
        arc_length("cbrt(x-0.3)^2", 0.0, 1.0).unwrap(),
        1.619_518_873_376_437_9,
        1e-11,
        "arc cbrt(x-0.3)^2",
    );
    // Guards.
    rel_close(
        arc_length("abs(x-0.3)", 0.0, 1.0).unwrap(),
        std::f64::consts::SQRT_2,
        1e-12,
        "arc kink",
    );
    rel_close(
        arc_length("sqrt(x)", 0.0, 1.0).unwrap(),
        1.478_942_857_544_597_5,
        1e-12,
        "arc endpoint cusp",
    );
    rel_close(
        arc_length("sin(x)", 0.0, std::f64::consts::PI).unwrap(),
        3.820_197_789_027_712,
        1e-11,
        "arc sin half period",
    );
}

// Arc length where the cusp sits near one end of the
// interval, so the first midpoint sample is monotone
// and only subdivision reveals the dip; at scale the
// gap test accepted the very first chord sum.
#[test]
fn proof35_arc_length_cusp_near_endpoint() {
    rel_close(
        arc_length("1000000*sqrt(abs(x-0.3))", 0.25, 1.0).unwrap(),
        1_060_266.824_284_449_4,
        1e-9,
        "arc scaled cusp near lo",
    );
    rel_close(
        arc_length("sqrt(abs(x-0.3))", 0.25, 1.0).unwrap(),
        1.368_130_095_929_902,
        1e-11,
        "arc cusp near lo",
    );
}
