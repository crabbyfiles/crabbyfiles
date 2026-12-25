//! Proof/depth round 34: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Theme: singularities and cusps — where symmetry or a
//! depth cap made the graph layer report a plausible lie,
//! refuse a value that exists, or miss one entirely.

#![cfg(test)]

use crate::graph::{
    average_value, derivative, find_extrema, find_intersections, find_roots, integrate,
    second_derivative, tangent_line, ExtremumKind, GraphFunction,
};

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

// Endpoint singularities at a nonzero endpoint refused
// outright (proof33 chief-call): f64 node spacing beside
// hi bounds the representable tail, so tanh-sinh plateaued
// ~1.5e-8 short for 1/sqrt(1-x) and the acceptance test
// (correctly) would not report the plateau. The missing
// tail is not unknowable, though: f ~ C*d^-alpha in the
// endpoint distance d is fittable at representable d, the
// model integrates analytically, and the remainder is
// less singular. Same at a nonzero lo, both ends at
// once, and through average_value.
#[test]
fn proof34_integrate_endpoint_singularity_nonzero() {
    rel_close(
        integrate("1/sqrt(1-x)", 0.0, 1.0).unwrap(),
        2.0,
        1e-12,
        "int 1/sqrt(1-x)",
    );
    rel_close(
        integrate("1/sqrt(x-1)", 1.0, 2.0).unwrap(),
        2.0,
        1e-12,
        "int 1/sqrt(x-1)",
    );
    rel_close(
        integrate("1/sqrt(2-x)", 0.0, 2.0).unwrap(),
        2.828_427_124_746_19,
        1e-12,
        "int 1/sqrt(2-x)",
    );
    rel_close(
        integrate("(1-x)^(-0.75)", 0.0, 1.0).unwrap(),
        4.0,
        1e-12,
        "int (1-x)^-0.75",
    );
    rel_close(
        integrate("1/(1-x)^0.9", 0.0, 1.0).unwrap(),
        10.0,
        1e-11,
        "int (1-x)^-0.9",
    );
    rel_close(
        integrate("1/sqrt(1-x^2)", 0.0, 1.0).unwrap(),
        1.570_796_326_794_896_6,
        1e-12,
        "int 1/sqrt(1-x^2) half",
    );
    rel_close(
        integrate("1/sqrt(1-x^2)", -1.0, 1.0).unwrap(),
        3.141_592_653_589_793,
        1e-12,
        "int 1/sqrt(1-x^2) both ends",
    );
    rel_close(
        integrate("1/sqrt(100-x)", 0.0, 100.0).unwrap(),
        20.0,
        1e-12,
        "int 1/sqrt(100-x)",
    );
    rel_close(
        average_value("1/sqrt(1-x)", 0.0, 1.0).unwrap(),
        2.0,
        1e-12,
        "avg 1/sqrt(1-x)",
    );
    // Guards: divergent endpoint singularities stay refused,
    // and the log singularity keeps its accuracy.
    assert!(integrate("1/(1-x)", 0.0, 1.0).is_none());
    assert!(integrate("1/(x-1)", 1.0, 2.0).is_none());
    rel_close(
        integrate("ln(1-x)", 0.0, 1.0).unwrap(),
        -1.0,
        1e-12,
        "int ln(1-x)",
    );
}

// Interior singularities: adaptive Simpson accepted its
// depth-cap segment however large the delta, so
// 1/sqrt(abs(x-0.3)) read 1.2e-6 relative low,
// ln(abs(x-0.3)) 5e-11 off, and tan(x) across its pole
// at pi/2 returned 0.163 — a finite number for a
// divergent integral. A segment that cannot converge
// must be split at the singularity it is circling (each
// half is then an endpoint singularity) or refused;
// a pole (alpha >= 1) refuses.
#[test]
fn proof34_integrate_interior_singularity() {
    rel_close(
        integrate("1/sqrt(abs(x-0.3))", 0.0, 1.0).unwrap(),
        2.768_765_168_078_483_3,
        1e-12,
        "int 1/sqrt(abs(x-0.3))",
    );
    rel_close(
        integrate("ln(abs(x-0.3))", 0.0, 1.0).unwrap(),
        -1.610_864_302_054_893_5,
        1e-12,
        "int ln(abs(x-0.3))",
    );
    rel_close(
        integrate("1/sqrt(abs(x))", -1.0, 1.0).unwrap(),
        4.0,
        1e-12,
        "int 1/sqrt(abs(x)) midpoint",
    );
    rel_close(
        integrate("1/sqrt(abs(x-0.5))", 0.0, 1.0).unwrap(),
        2.828_427_124_746_19,
        1e-12,
        "int 1/sqrt(abs(x-0.5)) midpoint",
    );
    // Divergent interior poles: no principal-value fake.
    assert!(integrate("tan(x)", 0.0, 1.6).is_none(), "tan across pole");
    assert!(integrate("1/abs(x-0.5)", 0.0, 1.0).is_none());
    assert!(integrate("1/(x-0.5)", 0.0, 1.0).is_none());
    assert!(integrate("1/(x-0.3)", 0.0, 1.0).is_none());
    assert!(integrate("1/x^2", -1.0, 1.0).is_none());
}

// Derivative at a cusp-smooth point refused: x*abs(x)
// has derivative 0 at 0, but the central difference is
// exactly h (an h^1 term, not the h^2 expansion Romberg
// assumes), so successive diagonals never agreed
// relatively and the fallback rejected it. Same for
// |x|^1.5*sign(x) (central ~ sqrt(h)) and x*sqrt(abs(x)).
// The one-sided slopes agree at these points; only the
// convergence rate differs. Guards: genuine cusps/kinks
// (cbrt, abs, sqrt(abs)) stay refused.
#[test]
fn proof34_derivative_cusp_smooth() {
    abs_close(derivative("x*abs(x)", 0.0).unwrap(), 0.0, 1e-12, "d x|x|");
    abs_close(
        derivative("x+x*abs(x)", 0.0).unwrap(),
        1.0,
        1e-12,
        "d x+x|x|",
    );
    abs_close(
        derivative("abs(x)^1.5*sign(x)", 0.0).unwrap(),
        0.0,
        1e-12,
        "d |x|^1.5 sign",
    );
    abs_close(
        derivative("x*sqrt(abs(x))", 0.0).unwrap(),
        0.0,
        1e-12,
        "d x sqrt|x|",
    );
    abs_close(
        derivative("(x-1)*abs(x-1)", 1.0).unwrap(),
        0.0,
        1e-12,
        "d (x-1)|x-1| at 1",
    );
    let (slope, intercept) = tangent_line("x*abs(x)", 0.0).unwrap();
    abs_close(slope, 0.0, 1e-12, "tangent x|x| slope");
    abs_close(intercept, 0.0, 1e-12, "tangent x|x| intercept");
    // Guards.
    assert!(derivative("cbrt(x)", 0.0).is_none());
    assert!(derivative("abs(x)", 0.0).is_none());
    assert!(derivative("sqrt(abs(x))", 0.0).is_none());
    assert!(derivative("cbrt(x)^2", 0.0).is_none());
}

// Second derivative at a symmetric cusp read exactly 0:
// the central second difference of an odd function is
// identically zero, so cbrt(x), x*abs(x) (one-sided second
// derivatives -2/+2), |x|^1.5*sign(x) and x*sqrt(abs(x))
// all reported f''(0) = 0 where no second derivative
// exists. The one-sided second differences disagree /
// diverge there; at a genuine flat point (x^3, x^4,
// sin at 0) they shrink to the central value.
#[test]
fn proof34_second_derivative_symmetric_cusp() {
    assert!(second_derivative("cbrt(x)", 0.0).is_none(), "d2 cbrt");
    assert!(
        second_derivative("cbrt(x-1)", 1.0).is_none(),
        "d2 cbrt(x-1)"
    );
    assert!(second_derivative("x*abs(x)", 0.0).is_none(), "d2 x|x|");
    assert!(
        second_derivative("abs(x)^1.5*sign(x)", 0.0).is_none(),
        "d2 |x|^1.5 sign"
    );
    assert!(
        second_derivative("x*sqrt(abs(x))", 0.0).is_none(),
        "d2 x sqrt|x|"
    );
    assert!(
        second_derivative("1e-12*cbrt(x)", 0.0).is_none(),
        "scaled cbrt"
    );
    // Guards: genuine zeros and ordinary points still read.
    abs_close(second_derivative("x^3", 0.0).unwrap(), 0.0, 1e-12, "d2 x^3");
    abs_close(second_derivative("x^4", 0.0).unwrap(), 0.0, 1e-12, "d2 x^4");
    abs_close(
        second_derivative("sin(x)", 0.0).unwrap(),
        0.0,
        1e-12,
        "d2 sin",
    );
    rel_close(
        second_derivative("sin(1000*x)", 0.001).unwrap(),
        -841_470.984_807_896_5,
        1e-12,
        "d2 sin(1000x)",
    );
    abs_close(
        second_derivative("abs(x)^2.5", 0.0).unwrap(),
        0.0,
        1e-9,
        "d2 |x|^2.5",
    );
}

// Extrema location: ternary search stopped ~7e-18 from a
// cusp minimum, which for sqrt(abs(x)) is y = 2.7e-9
// instead of 0, and the flat quartic minima of x^4-2x^2
// were located only to 3e-9 (function values there are
// flat to f64 rounding; the location needs parabolic /
// derivative information at a resolvable scale, and the
// final point should be the best representable neighbour).
#[test]
fn proof34_extrema_cusp_and_flat_location() {
    let e = find_extrema("sqrt(abs(x))", -1.0, 1.0);
    assert_eq!(e.len(), 1, "sqrt|x| extrema: {e:?}");
    assert_eq!(e[0].kind, ExtremumKind::Minimum);
    abs_close(e[0].x, 0.0, 1e-15, "sqrt|x| min x");
    abs_close(e[0].y, 0.0, 1e-9, "sqrt|x| min y");

    let e = find_extrema("sqrt(abs(x-0.3))", -1.0, 1.0);
    assert_eq!(e.len(), 1, "sqrt|x-0.3| extrema: {e:?}");
    abs_close(e[0].x, 0.3, 1e-12, "sqrt|x-0.3| min x");
    abs_close(e[0].y, 0.0, 1e-8, "sqrt|x-0.3| min y");

    let e = find_extrema("x^4-2*x^2", -2.0, 2.0);
    assert_eq!(e.len(), 3, "quartic extrema: {e:?}");
    abs_close(e[0].x, -1.0, 1e-11, "quartic min x left");
    abs_close(e[0].y, -1.0, 1e-12, "quartic min y left");
    abs_close(e[1].x, 0.0, 1e-11, "quartic max x");
    abs_close(e[2].x, 1.0, 1e-11, "quartic min x right");
    abs_close(e[2].y, -1.0, 1e-12, "quartic min y right");
}

// Tangential cusp root missed: sqrt(abs(x-0.3)) touches
// zero at x = 0.3, but at the closest representable x
// the gap is sqrt(ulp) ~ 3e-9, above refine_tangent's
// absolute 1e-9 acceptance, so no root (and no
// intersection with the axis) was reported. Acceptance
// must recognise a gap that has collapsed to the
// x-resolution floor of a cusp, while a genuine
// near-miss (offset 1e-3, or a scaled one) stays out.
#[test]
fn proof34_tangent_cusp_root() {
    let roots = find_roots("sqrt(abs(x-0.3))", -1.0, 1.0);
    assert_eq!(roots.len(), 1, "sqrt|x-0.3| roots: {roots:?}");
    abs_close(roots[0], 0.3, 1e-12, "sqrt|x-0.3| root");

    let fns = vec![
        GraphFunction::new("sqrt(abs(x-0.3))"),
        GraphFunction::new("0"),
    ];
    let hits = find_intersections(&fns, -1.0, 1.0);
    assert_eq!(hits.len(), 1, "sqrt|x-0.3| intersections: {hits:?}");
    abs_close(hits[0].x, 0.3, 1e-12, "intersection x");

    // Cusp root at an irrational point: closest f64 x to
    // pi leaves gap sqrt(ulp) ~ 1.5e-8.
    let roots = find_roots("sqrt(abs(sin(x)))", 0.0, 4.0);
    assert_eq!(roots.len(), 2, "sqrt|sin x| roots: {roots:?}");
    abs_close(roots[1], std::f64::consts::PI, 1e-12, "sqrt|sin x| root");

    // Guards: near misses are not roots/touches.
    assert!(find_roots("sqrt(abs(x-0.3))+0.001", -1.0, 1.0).is_empty());
    assert!(find_roots("(x-0.3)^2+1e-6", -1.0, 1.0).is_empty());
    let roots = find_roots("(x-0.3)^2", -1.0, 1.0);
    assert_eq!(roots.len(), 1, "(x-0.3)^2 roots: {roots:?}");
    abs_close(roots[0], 0.3, 1e-12, "(x-0.3)^2 root");
}
