//! Proof/depth round 30: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::analysis::*;
use crate::applied::*;
use crate::leap18::*;
use crate::leap19::*;
use crate::leap22::*;

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}

// Gamma front factor past the 1e6 BigFloat band: the f64
// Stirling-combined form's a*ln1p((x-a)/a) term is ~1e4
// magnitude at a = 5e6, x = a - 1e4, so its spacing alone
// put P 1.2e-12 relative off; at a = 9e6 both tails were
// 5e-13 / 1.3e-12 off (proof29 chief-call).
#[test]
fn proof30_gamma_large_shape_front() {
    rel_close(
        regularized_gamma_p(5e6, 4_990_000.0).unwrap(),
        3.821_070_528_754_404e-6,
        2e-15,
        "P(5e6, a-1e4)",
    );
    rel_close(
        regularized_gamma_q(2e6, 2_001_000.0).unwrap(),
        0.239_713_439_053_063_75,
        2e-15,
        "Q(2e6, a+1e3)",
    );
    rel_close(
        regularized_gamma_p(9e6, 8_990_000.0).unwrap(),
        0.000_427_329_675_402_358,
        2e-15,
        "P(9e6, a-1e4)",
    );
    rel_close(
        regularized_gamma_q(9e6, 9_010_000.0).unwrap(),
        0.000_430_795_043_164_891_2,
        2e-15,
        "Q(9e6, a+1e4)",
    );
}

// gamma_cdf inherits the same front factor: 5.2e-15 off
// at shape 2e6.
#[test]
fn proof30_gamma_cdf_large_shape() {
    rel_close(
        gamma_cdf(2_001_000.0, 2e6, 1.0).unwrap(),
        0.760_286_560_946_936_2,
        2e-15,
        "gamma cdf shape 2e6",
    );
}

// Incomplete-beta front factor past the 1e6 BigFloat
// band: the f64 Stirling form's shape*ln1p terms put
// I_0.4(2e6, 3e6) 1.2e-15 and the I_0.499(5e6, 5e6) tail
// 1.4e-12 relative off.
#[test]
fn proof30_ibeta_large_shape_front() {
    rel_close(
        regularized_incomplete_beta(0.4, 2e6, 3e6).unwrap(),
        0.500_024_278_854_786_5,
        5e-16,
        "ibeta(0.4, 2e6, 3e6)",
    );
    rel_close(
        regularized_incomplete_beta(0.499, 5e6, 5e6).unwrap(),
        1.269_763_590_115_864_5e-10,
        2e-15,
        "ibeta(0.499, 5e6, 5e6)",
    );
}

// f_cdf routes through the same front factor:
// 3.6e-14 relative off at d1 = d2 = 2e6.
#[test]
fn proof30_f_cdf_large_df() {
    rel_close(
        f_cdf(1.001, 2e6, 2e6).unwrap(),
        0.760_140_118_523_221_2,
        2e-15,
        "F cdf df 2e6",
    );
}

// beta_pdf past the 1e6 double-double band: the f64
// Stirling/KL form was 1.4e-15 / 1.6e-15 relative off.
#[test]
fn proof30_beta_pdf_large_shape() {
    rel_close(
        beta_pdf(0.4, 2e6, 3e6).unwrap(),
        1820.913_954_883_003_8,
        5e-16,
        "beta pdf (2e6, 3e6)",
    );
    rel_close(
        beta_pdf(0.499, 5e6, 5e6).unwrap(),
        5.200_376_390_207_055e-6,
        5e-16,
        "beta pdf (5e6, 5e6)",
    );
}

// gamma_pdf past the 1e6 DD band (6.8e-16 off at shape
// 5e6) and beta_function past its 1e6 BigFloat band
// (1.3e-15 off at (2e6, 2)).
#[test]
fn proof30_gamma_pdf_beta_function_large() {
    rel_close(
        gamma_pdf(4_999_000.0, 5e6, 1.0).unwrap(),
        0.000_161_464_363_288_748_28,
        3e-16,
        "gamma pdf shape 5e6",
    );
    rel_close(
        beta_function(2e6, 2.0).unwrap(),
        2.499_998_750_000_625e-13,
        5e-16,
        "beta(2e6, 2)",
    );
}

// student_t_pdf past the df <= 1e7 DD band: the f64
// Stirling form's (z + 1/2) ln1p(t^2/df) rounding is
// amplified by z (7.4e-15 at df = 2e7, 1.4e-14 at 1e8).
#[test]
fn proof30_student_t_pdf_huge_df() {
    rel_close(
        student_t_pdf(3.0, 2e7).unwrap(),
        0.004_431_851_846_620_736,
        5e-16,
        "t pdf df=2e7",
    );
    rel_close(
        student_t_pdf(3.0, 1e8).unwrap(),
        0.004_431_849_098_874_519,
        5e-16,
        "t pdf df=1e8",
    );
}

// spherical_bessel_j Miller (downward) recurrence still
// runs in f64: j_1000(500) was 1.6e-14, j_500(100)
// 2.6e-15, j_200(100) 2.1e-15 relative off.
#[test]
fn proof30_spherical_bessel_miller() {
    rel_close(
        spherical_bessel_j(1000, 500.0).unwrap(),
        5.714_373_268_932_020e-200,
        5e-16,
        "j1000(500)",
    );
    rel_close(
        spherical_bessel_j(500, 100.0).unwrap(),
        6.614_047_719_336_051e-289,
        5e-16,
        "j500(100)",
    );
    rel_close(
        spherical_bessel_j(200, 100.0).unwrap(),
        1.332_916_160_692_668_4e-42,
        5e-16,
        "j200(100)",
    );
}

// spherical_bessel_j n = 1 closed form in f64
// (proof29 chief-call): at the represented first root
// of tan x = x the sin/x^2 - cos/x cancellation read
// exactly 0 against the true -7.2e-18.
#[test]
fn proof30_spherical_bessel_j1_root() {
    let got = spherical_bessel_j(1, 4.493_409_457_909_064).unwrap();
    assert!(
        (got - (-7.218_300_729_428_197e-18)).abs() <= 2e-18,
        "j1 at root: got {got:e}"
    );
}

// xnpv summed value/(1+rate)^years in f64: two level
// flows a leap year apart at rate 1e-4 cancel to
// -0.10026 and were 1.4e-13 relative off.
#[test]
fn proof30_xnpv_cancellation() {
    let flows = [
        (Date::new(2024, 1, 1).unwrap(), -1000.0),
        (Date::new(2025, 1, 1).unwrap(), 1000.0),
    ];
    rel_close(
        xnpv(0.0001, &flows).unwrap(),
        -0.100_263_932_474_248_6,
        2e-15,
        "xnpv cancelling flows",
    );
}

// xirr bisected on the f64 xnpv: a true rate of
// ~1e-6 came back 8.6e-11 relative off, and even the
// textbook 10% case was 1.1e-15 off.
#[test]
fn proof30_xirr_tiny_rate() {
    let flows = [
        (Date::new(2024, 1, 1).unwrap(), -1000.0),
        (Date::new(2025, 1, 1).unwrap(), 1000.001),
    ];
    rel_close(
        xirr(&flows).unwrap(),
        9.972_677_581_768_721e-7,
        2e-14,
        "xirr tiny",
    );
    let flows = [
        (Date::new(2024, 1, 1).unwrap(), -1000.0),
        (Date::new(2024, 12, 31).unwrap(), 1100.0),
    ];
    rel_close(xirr(&flows).unwrap(), 0.1, 2e-15, "xirr 10%");
}

// bond_yield compared the f64-rounded bond price
// against the target (proof29 chief-call): at a
// ~1e-9 yield the price spacing capped the yield
// 3.7e-10 relative off; a short zero-coupon bond was
// 7.0e-15 off.
#[test]
fn proof30_bond_yield_price_rounding() {
    rel_close(
        bond_yield(99.999_999, 1e-9, 360, 2).unwrap(),
        1.055_555_560_707_73e-9,
        2e-14,
        "bond yield tiny coupon",
    );
    rel_close(
        bond_yield(99.0, 0.0, 2, 2).unwrap(),
        0.010_075_630_518_424_151,
        2e-15,
        "bond yield short zero",
    );
}

// black76 kept the 64-panel Simpson CDF difference
// that proof29 removed from Black-Scholes: a deep-OTM
// put (s = 0.2, d ~ 3.7) was 4.2e-10 relative off.
#[test]
fn proof30_black76_otm_put_simpson() {
    let q = black76(ExoticKind::Put, 100.0, 50.0, 0.2, 1.0, 0.95).unwrap();
    rel_close(
        q.price,
        0.000_895_953_633_671_268_4,
        2e-14,
        "black76 put OTM",
    );
}

// bivariate_normal_cdf integrated with a flat 1e-13
// absolute Simpson tolerance: (0, 0, 1/2) read
// 5.2e-14 relative off the exact 1/3, the (-3, -3)
// tail 2.8e-12, and (1, 2, 0.3) 1.6e-13.
#[test]
fn proof30_bivariate_normal_cdf_tolerance() {
    rel_close(
        bivariate_normal_cdf(0.0, 0.0, 0.5).unwrap(),
        1.0 / 3.0,
        2e-15,
        "bvn(0,0,1/2)",
    );
    rel_close(
        bivariate_normal_cdf(-3.0, -3.0, 0.9).unwrap(),
        0.000_610_404_385_303_778_7,
        2e-15,
        "bvn(-3,-3,0.9)",
    );
    rel_close(
        bivariate_normal_cdf(1.0, 2.0, 0.3).unwrap(),
        0.827_282_511_535_083,
        2e-15,
        "bvn(1,2,0.3)",
    );
}
