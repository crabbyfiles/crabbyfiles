//! Proof/depth round 33: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::analysis::{geometric_mean, summarize};
use crate::engine::{evaluate, AngleMode};
use crate::graph::{
    arc_length, find_extrema, find_inflections, find_intersections, find_roots, integrate,
    second_derivative, GraphFunction,
};
use crate::leap11::{binary_entropy, bsc_capacity};
use crate::leap9::{js_divergence_bits, kl_divergence_bits, mutual_information_bits};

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

fn eval_rad(expr: &str) -> f64 {
    evaluate(expr, AngleMode::Rad).unwrap()
}

fn eval_deg(expr: &str) -> f64 {
    evaluate(expr, AngleMode::Deg).unwrap()
}

// Second derivative accepted the first central second
// difference whose successor agreed to 0.1%: truncation
// (kh)^2/12 left sin(1000x) 2.1e-4 relative off,
// ln(x) at 0.001 3.1e-4 off, exp(100x) 2.1e-6 off
// (the derivative twin was fixed in proof32).
#[test]
fn proof33_second_derivative_accuracy() {
    rel_close(
        second_derivative("sin(1000*x)", 0.001).unwrap(),
        -841_470.984_807_896_5,
        1e-12,
        "d2 sin(1000x) at 0.001",
    );
    rel_close(
        second_derivative("ln(x)", 0.001).unwrap(),
        -1_000_000.0,
        1e-12,
        "d2 ln(x) at 0.001",
    );
    rel_close(
        second_derivative("exp(100*x)", 0.01).unwrap(),
        27_182.818_284_590_452,
        1e-12,
        "d2 exp(100x) at 0.01",
    );
    rel_close(
        second_derivative("sqrt(x)", 1.0).unwrap(),
        -0.25,
        1e-12,
        "d2 sqrt(x) at 1",
    );
    // Guards: kinks/jumps still refused, flat zero accepted.
    assert!(second_derivative("abs(x)", 0.0).is_none());
    assert!(second_derivative("floor(x)", 1.0).is_none());
    abs_close(
        second_derivative("x^4", 0.0).unwrap(),
        0.0,
        1e-12,
        "d2 x^4 at 0",
    );
}

// Inflections of sin(10x) / sin(100x) came back empty:
// bisection on the second derivative hit points near the
// inflection where the old agreement test returned None
// (rounding noise grows like 1/h^2 there), and the whole
// candidate was discarded.
#[test]
fn proof33_inflections_oscillatory() {
    let points = find_inflections("sin(10*x)", 0.0, 1.0);
    assert_eq!(points.len(), 3, "sin(10x) inflections: {points:?}");
    abs_close(points[0].0, 0.314_159_265_358_979_3, 1e-12, "infl pi/10");
    abs_close(points[1].0, 0.628_318_530_717_958_6, 1e-12, "infl 2pi/10");
    abs_close(points[2].0, 0.942_477_796_076_937_9, 1e-12, "infl 3pi/10");
    let points = find_inflections("sin(100*x)", 0.0, 1.0);
    assert_eq!(points.len(), 31, "sin(100x) inflections: {points:?}");
    abs_close(points[0].0, 0.031_415_926_535_897_93, 1e-12, "infl pi/100");
    // Guards: pole and flat touch are not inflections.
    assert!(find_inflections("1/x", -1.0, 1.0).is_empty());
    assert!(find_inflections("x^4", -1.0, 1.0).is_empty());
}

// Adaptive Simpson stopped at a 1e-10 relative scale:
// exp(10x) was 3.1e-13 relative off, sqrt(x) 1.2e-11.
// The tanh-sinh endpoint route Richardson-extrapolated
// on a 1e-7 scale: 1/sqrt(x) read 4.6e-9 relative low.
#[test]
fn proof33_integrate_accuracy() {
    rel_close(
        integrate("exp(10*x)", 0.0, 1.0).unwrap(),
        2202.546_579_480_671_4,
        1e-13,
        "int exp(10x)",
    );
    rel_close(
        integrate("sin(1000*x)", 0.0, 1.0).unwrap(),
        0.000_437_620_923_709_297,
        // Quadrature noise floor: absolute-term sum ~0.64
        // against a 4.4e-4 integral puts ~1e-17 absolute
        // noise under any f64 rule; base was 2.3e-14 off.
        2e-14,
        "int sin(1000x)",
    );
    rel_close(
        integrate("sqrt(x)", 0.0, 1.0).unwrap(),
        0.666_666_666_666_666_6,
        1e-13,
        "int sqrt(x)",
    );
    rel_close(
        integrate("1/sqrt(x)", 0.0, 1.0).unwrap(),
        2.0,
        1e-13,
        "int 1/sqrt(x)",
    );
    // Right-endpoint singularity at hi = 1: f64 node
    // spacing below 1 is 5.5e-17, so the closest node
    // leaves a tail integral of ~1.5e-8 that no node
    // evaluation can represent. Honest refusal, or a
    // value within that tail, are both acceptable; the
    // old plateau value presented as converged was not.
    match integrate("1/sqrt(1-x)", 0.0, 1.0) {
        Some(v) => rel_close(v, 2.0, 2e-8, "int 1/sqrt(1-x)"),
        None => {}
    }
    // Guard: divergent endpoint still refused.
    assert!(integrate("1/x", 0.0, 1.0).is_none());
}

// Arc length accepted chord sums at a 1e-9 density and
// reported the (under-estimating) refined sum itself:
// sin over [0, pi] was 1.5e-10 relative low, x^2
// 1.7e-10 low, and sin(10x) exhausted the budget and
// returned None for a perfectly finite arc.
#[test]
fn proof33_arc_length_accuracy() {
    rel_close(
        arc_length("sin(x)", 0.0, std::f64::consts::PI).unwrap(),
        3.820_197_789_027_712,
        1e-12,
        "arc sin",
    );
    rel_close(
        arc_length("x^2", 0.0, 1.0).unwrap(),
        1.478_942_857_544_597_4,
        1e-12,
        "arc x^2",
    );
    rel_close(
        arc_length("sin(10*x)", 0.0, 1.0).unwrap(),
        6.672_618_318_191_149,
        1e-11,
        "arc sin(10x)",
    );
    // Guard: kink arc is exact.
    rel_close(
        arc_length("abs(x)", -1.0, 1.0).unwrap(),
        2.828_427_124_746_190_3,
        1e-12,
        "arc abs",
    );
}

// Root bisection stopped at a 1e-9 bracket and ternary
// extrema search is limited by flatness noise: the
// sin(100x) root was 8e-11 off, its extremum 1.1e-10.
#[test]
fn proof33_roots_extrema_accuracy() {
    let roots = find_roots("sin(100*x)", 0.0, 1.0);
    assert_eq!(roots.len(), 32);
    abs_close(roots[1], 0.031_415_926_535_897_93, 1e-12, "root pi/100");
    let extrema = find_extrema("sin(100*x)", 0.0, 1.0);
    assert_eq!(extrema.len(), 32);
    abs_close(
        extrema[0].x,
        0.015_707_963_267_948_966,
        1e-12,
        "extremum pi/200",
    );
    abs_close(extrema[0].y, 1.0, 1e-12, "extremum y");
}

// Intersection bisection stopped at a 1e-11 bracket:
// sin vs cos crossed 1.3e-12 away from pi/4.
#[test]
fn proof33_intersection_accuracy() {
    let points = find_intersections(
        &[GraphFunction::new("sin(x)"), GraphFunction::new("cos(x)")],
        0.0,
        3.0,
    );
    assert_eq!(points.len(), 1);
    abs_close(
        points[0].x,
        0.785_398_163_397_448_3,
        1e-13,
        "intersect pi/4",
    );
    rel_close(points[0].y, 0.707_106_781_186_547_5, 1e-13, "intersect y");
}

// deg/rad multiplied by the pre-rounded f64 factors
// 180/pi and pi/180 (1 ulp off the correctly rounded
// conversion in a large fraction of cases), and degree
// trig converted through the same factor, so sin(30)
// read 0.49999999999999994 and cos(60) 0.5000000000000001
// instead of the exact 1/2.
#[test]
fn proof33_angle_conversion_exact() {
    assert_eq!(eval_rad("deg(-8996.583797852409)"), -515_466.281_652_720_35);
    assert_eq!(eval_rad("rad(2485.9297103863646)"), 43.387_658_419_391_144);
    assert_eq!(eval_deg("sin(30)"), 0.5);
    assert_eq!(eval_deg("cos(60)"), 0.5);
    assert_eq!(eval_deg("tan(45)"), 1.0);
    assert_eq!(eval_deg("sec(60)"), 2.0);
    assert_eq!(eval_deg("cot(45)"), 1.0);
    // Guards: quadrant angles stay exact at any magnitude.
    assert_eq!(eval_deg("sin(3600000000000090)"), 1.0);
    assert_eq!(eval_deg("cos(3600000000000180)"), -1.0);
}

// mean rounded the exact sum to f64 before dividing
// (double rounding, 1 ulp off), and product multiplied
// mantissas in f64 (1 ulp off the exact product).
#[test]
fn proof33_mean_product_exact() {
    assert_eq!(
        eval_rad("mean(-17.69548082122037,-905.1946324233895,-558.9911014844469)"),
        -493.960_404_909_685_56
    );
    assert_eq!(
        eval_rad(
            "product(-69.70858436109518,-819.8636377675525,-323.85426523538615,\
             -619.0565597733273,7.242521438183985)"
        ),
        82_984_623_683.476_7
    );
    // Guards: cancelling extremes and signed zero survive.
    assert_eq!(eval_rad("product(1e308,10,1e-308)"), 10.0);
    assert_eq!(eval_rad("mean(1e308,1e308)"), 1e308);
    assert!(eval_rad("product(-0,5)").is_sign_negative());
}

// pctchange formed diff/|old|*100 in f64 (two roundings)
// and lerp formed a*(1-t)+b*t in scaled f64 (the 1-t
// rounding plus mantissa roundings): each 1 ulp off.
#[test]
fn proof33_pctchange_lerp_exact() {
    assert_eq!(
        eval_rad("pctchange(-247.92649611301192,898.7527148441638)"),
        462.507_730_692_280_23
    );
    assert_eq!(
        eval_rad("lerp(493.8231304983153,536.9666206773618,-1.0591873137658223)"),
        448.126_093_029_088_96
    );
    // Guards: opposite-signed extremes, exact endpoints.
    assert_eq!(eval_rad("pctchange(1e308,-1e308)"), -200.0);
    assert_eq!(eval_rad("lerp(5,7,0)"), 5.0);
    assert_eq!(eval_rad("lerp(5,7,1)"), 7.0);
}

// variance/stdev/rms/hypot accumulated squares and roots
// in f64: each landed 1 ulp off the exact value here.
#[test]
fn proof33_variance_rms_hypot_exact() {
    assert_eq!(
        eval_rad(
            "variance(29.78809521967463,212.74844598813277,473.35119343150245,\
             248.41215625764522,280.9180121214074,966.536640493486)"
        ),
        88_286.249_513_318_12
    );
    assert_eq!(
        eval_rad(
            "stdev(29.78809521967463,212.74844598813277,473.35119343150245,\
             248.41215625764522,280.9180121214074,966.536640493486)"
        ),
        297.130_021_225_251
    );
    assert_eq!(
        eval_rad(
            "rms(233.5193652990489,118.46880216318544,698.9226911723637,\
             97.20598899422421,276.4713893628775,969.8065799399365)"
        ),
        513.723_225_615_157_4
    );
    assert_eq!(
        eval_rad(
            "hypot(553.7034145280614,884.9785848825167,307.21253098403446,\
             232.76578850812862,69.26568290868165,21.266416745143275)"
        ),
        1115.160_981_098_293
    );
    // Guards: identical huge values have zero dispersion.
    assert_eq!(eval_rad("variance(1.7e308,1.7e308,1.7e308)"), 0.0);
    assert_eq!(eval_rad("hypot(3,4,12)"), 13.0);
}

// geomean multiplied mantissas in f64 and took powf;
// harmmean summed rounded reciprocals: 1 ulp off here.
// The analysis geometric_mean twin lost the DD log sum's
// low word in its f64 exp.
#[test]
fn proof33_geomean_harmmean_exact() {
    assert_eq!(
        eval_rad(
            "geomean(899.3260191973282,898.1872065645678,308.7525055888611,\
             873.5450645620722,684.7325339225574,161.9446404501348)"
        ),
        537.664_334_061_970_3
    );
    assert_eq!(
        eval_rad(
            "harmmean(452.1127179541097,108.53914944492831,255.37585252880132,\
             882.0208833273778,250.99134731817406,386.46783882650885)"
        ),
        260.344_361_978_864_87
    );
    assert_eq!(
        geometric_mean(&[
            899.326_019_197_328_2,
            898.187_206_564_567_8,
            308.752_505_588_861_1,
            873.545_064_562_072_2,
            684.732_533_922_557_4,
            161.944_640_450_134_8,
        ])
        .unwrap(),
        537.664_334_061_970_3
    );
    // Guards: subnormal means survive.
    assert_eq!(eval_rad("geomean(5e-324,5e-324)"), 5e-324);
    assert_eq!(eval_rad("harmmean(5e-324,5e-324)"), 5e-324);
}

// erfc past the 1.5 switch used an f64 continued
// fraction: 1.9e-15 relative off at 1.51, 2.4e-15 at
// 1.6 (the series side was fixed in proof32).
#[test]
fn proof33_erfc_continued_fraction_accuracy() {
    rel_close(
        eval_rad("erfc(1.51)"),
        0.032_723_251_871_288_36,
        2e-15,
        "erfc 1.51",
    );
    rel_close(
        eval_rad("erfc(1.6)"),
        0.023_651_616_655_355_985,
        2e-15,
        "erfc 1.6",
    );
    rel_close(
        eval_rad("erfc(2)"),
        0.004_677_734_981_047_266,
        2e-15,
        "erfc 2",
    );
}

// Integer powers went through f64 powi (repeated
// squaring rounds at every step): 1.1^10 and 2.7^13
// landed 1 ulp off the correctly rounded power.
// nthroot routed through powf(x, 1/n), amplifying the
// reciprocal's rounding; logb through f64 ln/ln.
#[test]
fn proof33_pow_nthroot_logb_exact() {
    assert_eq!(eval_rad("1.1^10"), 2.593_742_460_100_002_3);
    assert_eq!(eval_rad("2.7^13"), 405_255.515_301_897_95);
    rel_close(
        eval_rad("nthroot(1.0516961158784501e-10,0.20153820286425064)"),
        3.091_944_480_658_993e-50,
        1e-15,
        "nthroot small index",
    );
    assert_eq!(
        eval_rad("logb(24293511.68599117,0.017348903815690358)"),
        -4.194_566_373_855_719
    );
    // Guards: exact roots/powers stay exact.
    assert_eq!(eval_rad("nthroot(27,3)"), 3.0);
    assert_eq!(eval_rad("logb(8,2)"), 3.0);
    assert_eq!(eval_rad("2^10"), 1024.0);
}

// binary_entropy formed (1-p) in f64: at p = 1e-17 that
// is exactly 1 and the (1-p)log(1-p) term vanished,
// 2.5% low. bsc_capacity subtracted the f64 entropy
// from 1: at p = 0.49 it was 5.3e-14 relative off, and
// near 1/2 the capacity is pure cancellation noise.
#[test]
fn proof33_binary_entropy_bsc_accuracy() {
    rel_close(
        binary_entropy(1e-17).unwrap(),
        5.791_547_265_397_413e-16,
        1e-13,
        "H(1e-17)",
    );
    rel_close(
        bsc_capacity(0.49).unwrap(),
        0.000_288_558_247_190_080_8,
        1e-14,
        "bsc 0.49",
    );
    rel_close(
        bsc_capacity(0.499_999_99).unwrap(),
        2.885_390_078_740_443e-16,
        1e-12,
        "bsc near 1/2",
    );
    assert_eq!(binary_entropy(0.5).unwrap(), 1.0);
    assert_eq!(bsc_capacity(0.5).unwrap(), 0.0);
}

// KL divergence subtracted entropy from cross-entropy
// in f64: near-identical distributions read 9.6% low,
// JS 23% low through it, and mutual information of a
// near-independent joint 11% low (log differences of
// f64-rounded marginals).
#[test]
fn proof33_kl_js_mi_near_identical() {
    rel_close(
        kl_divergence_bits(&[0.500_000_01, 0.499_999_99], &[0.5, 0.5]).unwrap(),
        3.686_246_720_711_305e-16,
        1e-12,
        "KL near identical",
    );
    rel_close(
        js_divergence_bits(&[0.500_000_01, 0.499_999_99], &[0.5, 0.5]).unwrap(),
        7.213_475_236_893_939e-17,
        1e-12,
        "JS near identical",
    );
    rel_close(
        mutual_information_bits(&[&[0.250_000_01, 0.249_999_99], &[0.249_999_99, 0.250_000_01]])
            .unwrap(),
        1.154_156_031_496_177_5e-15,
        1e-12,
        "MI near independent",
    );
    // Guards: identical distributions diverge by exactly 0.
    assert_eq!(
        kl_divergence_bits(&[0.25, 0.75], &[0.25, 0.75]).unwrap(),
        0.0
    );
    assert_eq!(
        mutual_information_bits(&[&[0.25, 0.25], &[0.25, 0.25]]).unwrap(),
        0.0
    );
}

// summarize shared the mean double-rounding, summed
// squared deviations in plain f64, and reported
// variance as stdev^2 (another rounding): mean 1 ulp
// off, variance 2 ulp, stdev 1 ulp on this dataset.
#[test]
fn proof33_summarize_accuracy() {
    let s = summarize(&[
        -17.695_480_821_220_37,
        -905.194_632_423_389_5,
        -558.991_101_484_446_9,
    ])
    .unwrap();
    assert_eq!(s.mean, -493.960_404_909_685_56);
    let s = summarize(&[
        29.788_095_219_674_63,
        212.748_445_988_132_77,
        473.351_193_431_502_45,
        248.412_156_257_645_22,
        280.918_012_121_407_4,
        966.536_640_493_486,
    ])
    .unwrap();
    assert_eq!(s.variance_population, 88_286.249_513_318_12);
    assert_eq!(s.stdev_population, 297.130_021_225_251);
    assert_eq!(s.mean, 368.625_757_251_974_73);
}
