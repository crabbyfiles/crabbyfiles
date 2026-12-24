//! Proof/depth round 28: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::analysis::*;
use crate::applied::*;
use crate::leap19::*;
use crate::leap20::*;

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}

// The orthogonal-polynomial three-term recurrences ran in
// plain f64: near x = +-1 (and at high degree generally)
// the two terms nearly cancel, so P_50(0.999) was 2e-13
// relative off, P_123(0.777) 2.8e-14, P_500(0.99) 9e-15.
#[test]
fn proof28_legendre_recurrence_cancellation() {
    rel_close(
        legendre_p(50, 0.999).unwrap(),
        0.078_023_364_022_459_26,
        2e-15,
        "P50(0.999)",
    );
    rel_close(
        legendre_p(123, 0.777).unwrap(),
        -0.004_845_325_816_355_272,
        2e-15,
        "P123(0.777)",
    );
    rel_close(
        legendre_p(500, 0.99).unwrap(),
        0.056_132_463_950_420_22,
        2e-15,
        "P500(0.99)",
    );
    rel_close(
        legendre_p(500, 0.999).unwrap(),
        -0.155_517_235_195_912_4,
        2e-15,
        "P500(0.999)",
    );
    rel_close(
        legendre_p(200, 0.5).unwrap(),
        -0.015_650_531_003_771_745,
        2e-15,
        "P200(0.5)",
    );
}

// The coupled (P, P') recurrence has the same f64
// cancellation: P_50'(0.999) was 1.6e-14 relative off and
// P_200'(-0.999) 1.9e-14.
#[test]
fn proof28_legendre_deriv_recurrence_cancellation() {
    rel_close(
        legendre_p_and_deriv(50, 0.999).unwrap().1,
        617.902_656_867_873_8,
        2e-15,
        "P50'(0.999)",
    );
    rel_close(
        legendre_p_and_deriv(200, -0.999).unwrap().1,
        -1116.932_824_011_259_1,
        2e-15,
        "P200'(-0.999)",
    );
    rel_close(
        legendre_p_and_deriv(100, 0.99).unwrap().1,
        118.278_560_493_827_17,
        2e-15,
        "P100'(0.99)",
    );
}

// Associated Legendre upward recurrence in f64:
// P_100^3(0.99) was 8e-15 relative off, P_100^99(0.9)
// 8.2e-15, P_50^50(0.5) 2.5e-15 (the pmm product itself
// rounds at every one of the m factors).
#[test]
fn proof28_associated_legendre_cancellation() {
    rel_close(
        associated_legendre(100, 3, 0.99).unwrap(),
        200_906.711_717_696_76,
        2e-15,
        "P100^3(0.99)",
    );
    rel_close(
        associated_legendre(100, 99, 0.9).unwrap(),
        -1.192_425_282_242_561_8e151,
        2e-15,
        "P100^99(0.9)",
    );
    rel_close(
        associated_legendre(50, 50, 0.5).unwrap(),
        2.050_976_025_703_723_9e75,
        2e-15,
        "P50^50(0.5)",
    );
}

// Spherical harmonics: the normalised recurrence, the
// cos(theta) argument and the m*phi phase all rounded in
// f64, putting Y_100^0(0.5, 0) 8.5e-15 relative off and
// Y_80^-40(2, 1.3) 7.3e-15.
#[test]
fn proof28_spherical_harmonic_cancellation() {
    let v = spherical_harmonic(100, 0, 0.5, 0.0).unwrap();
    rel_close(v.re, 0.319_235_924_606_862_66, 2e-15, "Y100^0 re");
    let v = spherical_harmonic(80, -40, 2.0, 1.3).unwrap();
    rel_close(v.re, 0.011_178_142_777_074_905, 2e-15, "Y80^-40 re");
    rel_close(v.im, 0.067_664_342_963_382_02, 2e-15, "Y80^-40 im");
    let v = spherical_harmonic(50, 25, 1.0, 0.7).unwrap();
    rel_close(v.re, 0.047_922_867_191_906_04, 2e-15, "Y50^25 re");
    rel_close(v.im, -0.213_064_178_487_699_36, 2e-15, "Y50^25 im");
}

// Hermite recurrences in f64: He_50(2) was 1.3e-15
// relative off, H_150(-7) 1.1e-15, He_100(5) 3.6e-16
// (kept as a guard at the same tolerance).
#[test]
fn proof28_hermite_recurrence_cancellation() {
    rel_close(
        hermite_probabilists(50, 2.0).unwrap(),
        4.599_309_381_251_634e30,
        1e-15,
        "He50(2)",
    );
    rel_close(
        hermite_physicists(150, -7.0).unwrap(),
        -2.658_162_444_425_636_5e163,
        1e-15,
        "H150(-7)",
    );
    rel_close(
        hermite_physicists(100, 5.0).unwrap(),
        8.193_193_713_059_151e98,
        1e-15,
        "H100(5)",
    );
}

// Generalised Laguerre recurrence in f64:
// L_30^(-1/2)(1) was 1.3e-13 relative off (the terms
// cancel down to a 1.8e-3 result), L_100(0.001) 1.2e-13,
// L_50^(1/2)(10) 8.1e-16.
#[test]
fn proof28_laguerre_recurrence_cancellation() {
    rel_close(
        laguerre_generalized(30, -0.5, 1.0).unwrap(),
        -0.001_788_723_131_517_198_5,
        2e-15,
        "L30^-0.5(1)",
    );
    rel_close(
        laguerre_generalized(100, 0.0, 0.001).unwrap(),
        0.902_448_212_758_631_5,
        2e-15,
        "L100(0.001)",
    );
    rel_close(
        laguerre_generalized(50, 0.5, 10.0).unwrap(),
        17.291_668_683_827_2,
        2e-15,
        "L50^0.5(10)",
    );
}

// Jacobi recurrence in f64, coefficients included:
// P_100^(-1/2,-1/2)(0.999) was 8.5e-14 relative off,
// P_200^(10,20)(0.5) 5.1e-15, P_50^(1/2,1/2)(0.9)
// 2.2e-15.
#[test]
fn proof28_jacobi_recurrence_cancellation() {
    rel_close(
        jacobi_p(100, -0.5, -0.5, 0.999).unwrap(),
        -0.013_387_627_772_453_168,
        2e-15,
        "P100^-.5,-.5(0.999)",
    );
    rel_close(
        jacobi_p(200, 10.0, 20.0, 0.5).unwrap(),
        -129.182_476_328_681_99,
        2e-15,
        "P200^10,20(0.5)",
    );
    rel_close(
        jacobi_p(50, 0.5, 0.5, 0.9).unwrap(),
        -0.306_448_798_175_935_73,
        2e-15,
        "P50^.5,.5(0.9)",
    );
}

// Gauss rules: the Golub-Welsch Newton polish evaluated
// the orthonormal recurrence in f64, so node/weight pairs
// at order 128 carried ~1e-14-level errors (the 254th
// Legendre moment was 4.8e-14 relative off, the 200th
// 4e-14) and Jacobi(32, 1/2, 3/2) moments ~5e-15.
#[test]
fn proof28_gauss_rule_polish_accuracy() {
    let (xs, ws) = gauss_legendre(128).unwrap();
    rel_close(xs[127], 0.999_824_887_947_131_9, 2e-15, "GL128 node127");
    rel_close(ws[127], 0.000_449_380_960_292_090_4, 2e-14, "GL128 w127");
    for (k, want) in [
        (100i32, 0.019_801_980_198_019_802),
        (200, 0.009_950_248_756_218_905),
        (254, 0.007_843_137_254_901_961),
    ] {
        // Compensated moment sum: the plain sum's own
        // rounding would mask the rule's error.
        let mut sum = 0.0;
        let mut comp = 0.0;
        for (x, w) in xs.iter().zip(&ws) {
            let term = w * x.powi(k);
            let next = sum + term;
            if sum.abs() >= term.abs() {
                comp += (sum - next) + term;
            } else {
                comp += (term - next) + sum;
            }
            sum = next;
        }
        rel_close(sum + comp, want, 5e-15, "GL128 moment");
    }
    let (xs, ws) = gauss_jacobi(32, 0.5, 1.5).unwrap();
    for (k, want) in [
        (0i32, 1.570_796_326_794_896_6),
        (5, 0.122_718_463_030_851_3),
        (20, 0.025_160_880_188_796_123),
        (40, 0.009_377_705_504_789_787),
    ] {
        let mut sum = 0.0;
        let mut comp = 0.0;
        for (x, w) in xs.iter().zip(&ws) {
            let term = w * x.powi(k);
            let next = sum + term;
            if sum.abs() >= term.abs() {
                comp += (sum - next) + term;
            } else {
                comp += (term - next) + sum;
            }
            sum = next;
        }
        rel_close(sum + comp, want, 2e-15, "GJ32 moment");
    }
}

// Hypergeometric PMF small-cell path formed ln C(n, k)
// through the f64 ln_beta Stirling forms, whose terms
// are ~n in magnitude: at population 1e5 the log's own
// spacing put PMF(0) ~1e-11 relative off, and the CDF
// seeded from it inherited the error (CDF(5) at
// population 1e5 was 1.4e-11 relative off).
#[test]
fn proof28_hypergeometric_ln_beta_cancellation() {
    rel_close(
        hypergeometric_pmf(0, 100_000, 500, 1000).unwrap(),
        0.006_487_933_125_909_802,
        2e-15,
        "hyper_pmf(0,1e5,500,1000)",
    );
    rel_close(
        hypergeometric_cdf(5, 100_000, 500, 1000).unwrap(),
        0.615_966_919_041_741_7,
        2e-15,
        "hyper_cdf(5,1e5,500,1000)",
    );
    rel_close(
        hypergeometric_cdf(490, 50_000, 25_000, 1000).unwrap(),
        0.271_957_981_345_232_06,
        2e-15,
        "hyper_cdf(490,5e4,25000,1000)",
    );
    rel_close(
        hypergeometric_cdf(250, 2000, 1000, 500).unwrap(),
        0.520_590_134_770_769_9,
        2e-15,
        "hyper_cdf(250,2000,1000,500)",
    );
    rel_close(
        hypergeometric_cdf(5, 10_000, 100, 100).unwrap(),
        0.999_519_667_649_641,
        2e-15,
        "hyper_cdf(5,1e4,100,100)",
    );
}

// pareto_cdf used -expm1(alpha * ln1p((xm - x)/x)) at
// every x: far from xm the ln1p argument sits near -1,
// where its f64 rounding is amplified by 1/(1+u) = x/xm,
// putting CDF(1e8, 1, 1/2) 2.5e-13 relative off and
// CDF(1e6, 1, 1/2) 1.4e-14.
#[test]
fn proof28_pareto_cdf_far_tail() {
    rel_close(
        pareto_cdf(1e8, 1.0, 0.5).unwrap(),
        0.9999,
        2e-15,
        "pareto_cdf(1e8,1,0.5)",
    );
    rel_close(
        pareto_cdf(1e6, 1.0, 0.5).unwrap(),
        0.999,
        2e-15,
        "pareto_cdf(1e6,1,0.5)",
    );
    rel_close(
        pareto_cdf(100.0, 1.0, 0.1).unwrap(),
        0.369_042_655_519_806_77,
        2e-15,
        "pareto_cdf(100,1,0.1)",
    );
}

// Beta/gamma/F pdfs formed the log density in f64 even
// at moderate shapes (one shape below the Stirling
// switch, or the combined Stirling form's shape*bracket
// term): beta_pdf(0.99, 500, 5) was 4e-15 relative off,
// gamma_pdf(1000, 450, 2) / chi_square_pdf(1000, 900)
// 1.9e-14, f_pdf(10, 2, 500) 6.2e-15.
#[test]
fn proof28_pdf_log_density_cancellation() {
    rel_close(
        beta_pdf(0.99, 500.0, 5.0).unwrap(),
        88.157_817_782_054_13,
        2e-15,
        "beta_pdf(0.99,500,5)",
    );
    rel_close(
        beta_pdf(0.01, 0.5, 200.0).unwrap(),
        10.791_264_876_611_879,
        2e-15,
        "beta_pdf(0.01,0.5,200)",
    );
    rel_close(
        gamma_pdf(1000.0, 450.0, 2.0).unwrap(),
        0.000_636_183_725_392_570_5,
        2e-15,
        "gamma_pdf(1000,450,2)",
    );
    rel_close(
        chi_square_pdf(1000.0, 900.0).unwrap(),
        0.000_636_183_725_392_570_5,
        2e-15,
        "chi_square_pdf(1000,900)",
    );
    rel_close(
        f_pdf(10.0, 2.0, 500.0).unwrap(),
        0.000_053_043_458_883_693_53,
        2e-15,
        "f_pdf(10,2,500)",
    );
    rel_close(
        f_pdf(0.01, 5.0, 200.0).unwrap(),
        0.007_382_027_434_581_29,
        2e-15,
        "f_pdf(0.01,5,200)",
    );
}

// normal_cdf's erfc continued fraction (Lentz) ran in
// f64 with a delta-1 < 1e-16 stop: the tail was 9.2e-15
// relative off at z = -10 and 5.8e-15 at z = -8;
// lognormal_cdf inherits it.
#[test]
fn proof28_normal_cdf_tail_accuracy() {
    rel_close(
        normal_cdf(-10.0),
        7.619_853_024_160_526e-24,
        2e-15,
        "normal_cdf(-10)",
    );
    rel_close(
        normal_cdf(-8.0),
        6.220_960_574_271_784e-16,
        2e-15,
        "normal_cdf(-8)",
    );
    rel_close(
        normal_cdf(-6.0),
        9.865_876_450_376_981e-10,
        2e-15,
        "normal_cdf(-6)",
    );
    rel_close(
        lognormal_cdf(1e-8, 0.0, 1.0).unwrap(),
        4.483_434_391_657_498e-76,
        2e-15,
        "lognormal_cdf(1e-8,0,1)",
    );
}

// Carlson RF/RD duplication in scaled f64 arithmetic:
// with arguments spanning many orders of magnitude the
// iteration count grows and each step rounds, so
// RF(0, 1e-12, 1) and RD(0, 1e-6, 1) drifted, and
// elliptic_f(pi/2, 0.999999) (RF at cos^2 ~ 3.7e-33)
// was 1.5e-14 relative off although elliptic_k at the
// same m was accurate.
#[test]
fn proof28_carlson_extreme_ratio_accuracy() {
    rel_close(
        carlson_rf(0.0, 1e-12, 1.0).unwrap(),
        15.201_804_919_087_715,
        2e-15,
        "carlson_rf(0,1e-12,1)",
    );
    rel_close(
        carlson_rd(0.0, 1e-6, 1.0).unwrap(),
        21.882_164_581_932_386,
        2e-15,
        "carlson_rd(0,1e-6,1)",
    );
    rel_close(
        elliptic_f(std::f64::consts::FRAC_PI_2, 0.999_999).unwrap(),
        8.294_051_463_601_001,
        2e-15,
        "elliptic_f(pi/2,0.999999)",
    );
    rel_close(
        elliptic_f(1.5, 0.999_999_999_999).unwrap(),
        3.340_677_542_749_309_9,
        2e-15,
        "elliptic_f(1.5,1-1e-12)",
    );
}
