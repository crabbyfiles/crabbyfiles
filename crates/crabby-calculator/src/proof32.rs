//! Proof/depth round 32: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::convert::*;
use crate::engine::{evaluate, lgamma, AngleMode};
use crate::graph::derivative;
use crate::leap21::*;

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}

fn eval_rad(expr: &str) -> f64 {
    evaluate(expr, AngleMode::Rad).unwrap()
}

// acsc via asin(1/x): at x = 1 + 2^-27 the reciprocal's
// rounding is amplified by 1/sqrt(1-u^2) ~ 8192, putting
// the result 2.9e-13 relative off (the asec twin was fixed
// in proof25; acsc was missed).
#[test]
fn proof32_acsc_near_one() {
    rel_close(
        eval_rad("acsc(1.0000000074505806)"),
        1.570_674_256_482_775_6,
        2e-15,
        "acsc(1+2^-27)",
    );
    rel_close(
        eval_rad("acsc(-1.0000000074505806)"),
        -1.570_674_256_482_775_6,
        2e-15,
        "acsc(-1-2^-27)",
    );
    rel_close(
        evaluate("acsc(1.0000000074505806)", AngleMode::Deg).unwrap(),
        89.993_005_886_311_62,
        2e-15,
        "acsc deg near 1",
    );
    // Guard: huge x keeps the tiny true value, not 0.
    rel_close(eval_rad("acsc(1e308)"), 1e-308, 1e-12, "acsc(1e308)");
}

// Lanczos lgamma: absolute error ~1.8e-15 at x = 2.5
// (6.2e-15 relative, ~8 ulp), 2e-15 relative at 1.5.
#[test]
fn proof32_lgamma_accuracy() {
    rel_close(
        lgamma(2.5).unwrap(),
        0.284_682_870_472_919_2,
        2e-15,
        "lgamma 2.5",
    );
    rel_close(
        lgamma(1.5).unwrap(),
        -0.120_782_237_635_245_22,
        2e-15,
        "lgamma 1.5",
    );
    rel_close(
        lgamma(0.5).unwrap(),
        0.572_364_942_924_700_1,
        2e-15,
        "lgamma 0.5",
    );
    rel_close(
        lgamma(10.3).unwrap(),
        13.482_036_786_138_357,
        2e-15,
        "lgamma 10.3",
    );
    rel_close(
        eval_rad("lgamma(2.5)"),
        0.284_682_870_472_919_2,
        2e-15,
        "lgamma expr 2.5",
    );
}

// erfc for x <= 1.5 was 1 - erf_series(x): at x = 1.5 the
// subtraction amplifies erf's absolute error ~30x in
// relative terms.
#[test]
fn proof32_erfc_near_switch() {
    rel_close(
        eval_rad("erfc(1.5)"),
        0.033_894_853_524_689_274,
        2e-15,
        "erfc 1.5",
    );
    rel_close(
        eval_rad("erfc(1.4)"),
        0.047_714_880_237_351_19,
        2e-15,
        "erfc 1.4",
    );
    rel_close(
        eval_rad("erf(1.5)"),
        0.966_105_146_475_310_8,
        2e-15,
        "erf 1.5",
    );
}

// Temperature conversion routed (v-32)/9*5 (and mirror):
// two roundings, 1 ulp off the exact rational result in
// ~28% of cases.
#[test]
fn proof32_temperature_correctly_rounded() {
    assert_eq!(
        convert_named("Temperature", 946.315_629_171_604_3, "°F", "°C").unwrap(),
        507.953_127_317_557_97
    );
    assert_eq!(
        convert_named("Temperature", 6356.010_901_707_377, "°F", "°C").unwrap(),
        3513.339_389_837_432
    );
    assert_eq!(
        convert_named("Temperature", 3026.423_163_561_769, "°C", "°F").unwrap(),
        5479.561_694_411_184
    );
    // Difference conversion has the same double rounding.
    assert_eq!(
        convert_temperature_difference(23.817_278_083_610_972, "°F", "°C").unwrap(),
        13.231_821_157_561_651
    );
}

// Linear conversion pre-rounded the factor ratio
// f.to_base/t.to_base, then multiplied: 1 ulp off the
// correctly rounded value * f / t at represented factors.
#[test]
fn proof32_linear_convert_correctly_rounded() {
    assert_eq!(
        convert_named("Length", 836.461_451_274_388_8, "mi", "km").unwrap(),
        1346.154_217_839_729_9
    );
}

// Unit factors truncated below f64 precision: psi was
// 5.25e-14 relative off the exact lbf/in^2 value; ozf·in,
// lb/ft^3 and statC were 1 ulp off their exact definitions.
#[test]
fn proof32_unit_factor_precision() {
    assert_eq!(
        convert_named("Pressure", 1.0, "psi", "Pa").unwrap(),
        6894.757_293_168_362
    );
    assert_eq!(
        convert_named("Torque", 1.0, "ozf·in", "N·m").unwrap(),
        0.007_061_551_814_226_043_5
    );
    assert_eq!(
        convert_named("Density", 1.0, "lb/ft³", "kg/m³").unwrap(),
        16.018_463_373_960_138
    );
    assert_eq!(
        convert_named("Electric charge", 1.0, "statC", "C").unwrap(),
        3.335_640_951_981_520_7e-10
    );
}

// Imperial-mpg constant was 1 ulp above the exact
// 100 * 4.54609 / 1.609344, and mpg -> km/l routed through
// the l/100km intermediate (two roundings).
#[test]
fn proof32_fuel_economy_precision() {
    assert_eq!(
        convert_named("Fuel economy", 1.0, "mpg imp", "l/100km").unwrap(),
        282.480_936_331_822_14
    );
    assert_eq!(
        convert_named("Fuel economy", 30.0, "mpg imp", "l/100km").unwrap(),
        9.416_031_211_060_739
    );
    assert_eq!(
        convert_named("Fuel economy", 31.009_705_373_175_755, "mpg", "km/l").unwrap(),
        13.183_581_108_672_367
    );
}

// Numeric derivative accepted the first central difference
// whose one-sided slopes agreed to 2%: for sin(1000x) at
// x = 0.001 that is h = 1e-6 with (kh)^2/6 truncation,
// 1.7e-7 relative off, reported as the derivative.
#[test]
fn proof32_derivative_truncation() {
    rel_close(
        derivative("sin(1000*x)", 0.001).unwrap(),
        540.302_305_868_139_7,
        1e-12,
        "d sin(1000x) at 0.001",
    );
    rel_close(
        derivative("exp(10*x)", 0.3).unwrap(),
        200.855_369_231_876_67,
        1e-12,
        "d exp(10x) at 0.3",
    );
    // Guards: kinks/jumps still refused.
    assert!(derivative("abs(x)", 0.0).is_none());
    assert!(derivative("floor(x)", 1.0).is_none());
}

// Empty text: longest_repeated_substring refused (outer
// None) where its siblings answer Some(None) / Some(0).
#[test]
fn proof32_longest_repeated_empty() {
    assert_eq!(longest_repeated_substring(b"").unwrap(), None);
    assert_eq!(longest_repeated_substring(b"abcd").unwrap(), None);
}

// groebner_basis returned [1] at the first constant
// generator without validating the remaining generators:
// a mismatched-ring or forged generator after a constant
// was silently ignored instead of refused.
#[test]
fn proof32_groebner_constant_validates_rest() {
    let one = mpoly_constant(5, 2, 1).unwrap();
    let other_ring = mpoly_var(7, 2, 0).unwrap();
    assert!(groebner_basis(&[one.clone(), other_ring], MonomialOrder::Lex).is_none());
    let other_vars = mpoly_var(5, 3, 0).unwrap();
    assert!(groebner_basis(&[one.clone(), other_vars], MonomialOrder::Lex).is_none());
    // Guard: constant alone / with same-ring generators is [1].
    let x = mpoly_var(5, 2, 0).unwrap();
    let basis = groebner_basis(&[one, x], MonomialOrder::Lex).unwrap();
    assert_eq!(basis.len(), 1);
    assert_eq!(mpoly_eval(&basis[0], &[3, 4]).unwrap(), 1);
}

// perm_power refused exp = i64::MIN (checked_neg) although
// the power is perfectly computable.
#[test]
fn proof32_perm_power_min_exp() {
    // A 3-cycle has order 3; i64::MIN mod 3 = 1 (since
    // -2^63 = -(2^63), 2^63 mod 3 = 2), so p^(i64::MIN) = p^2
    // composed appropriately: p^-2^63 = (p^-1)^(2^63), and
    // exponent mod 3 for p^-1 is 2, giving (p^-1)^2 = p.
    let p = vec![1, 2, 0];
    assert_eq!(perm_power(&p, i64::MIN).unwrap(), p);
    let q = vec![1, 0, 3, 2];
    assert_eq!(perm_power(&q, i64::MIN).unwrap(), perm_identity(4).unwrap());
}

// BCH with even designed distance: 2*errors + erasures
// <= delta - 1 must decode, but the Forney-syndrome count
// used 2*floor((delta-1)/2) - e, one short when delta is
// even, so e.g. delta = 6 with 2 errors + 1 erasure and
// delta = 4 with 1 error + 1 erasure failed to decode.
#[test]
fn proof32_bch_even_distance_erasures() {
    for (m, delta, errors, erasures) in [(4u32, 6usize, 2usize, 1usize), (4, 4, 1, 1), (5, 6, 2, 1)]
    {
        let code = bch_code(m, delta).unwrap();
        let message: Vec<u8> = (0..code.k).map(|i| (i % 2) as u8).collect();
        let word = bch_encode(&code, &message).unwrap();
        let mut received = word.clone();
        // Erasures at the start, errors after them.
        let erasure_pos: Vec<usize> = (0..erasures).collect();
        for i in 0..errors {
            received[erasures + i] ^= 1;
        }
        for &pos in &erasure_pos {
            received[pos] ^= 1;
        }
        assert_eq!(
            bch_decode(&code, &received, &erasure_pos).unwrap(),
            word,
            "m={m} delta={delta} errors={errors} erasures={erasures}"
        );
    }
}

// HMAC refused a message of exactly MAX_HASH_INPUT bytes
// (the 64-byte inner pad pushed the streaming total past
// the cap) although the documented cap is on the input.
#[test]
fn proof32_hmac_max_message() {
    let message = vec![b'a'; MAX_HASH_INPUT];
    assert!(hmac_sha256(b"key", &message).is_some());
}
