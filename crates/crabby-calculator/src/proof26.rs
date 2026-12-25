//! Proof/depth round 26: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::analysis::*;
use crate::applied::*;
use crate::engine::{evaluate, AngleMode};
use crate::leap18::bivariate_normal_cdf;
use crate::leap20::{gauss_laguerre, gauss_legendre};
use crate::leap22::safety_stock;

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}
fn eval(s: &str) -> f64 {
    evaluate(s, AngleMode::Rad).unwrap()
}

// normal_inverse_cdf was the raw Acklam rational
// approximation (|error| ~1e-9 in z, documented in its own
// doc comment) with no refinement, although the erfc-based
// normal_cdf beside it is accurate to f64 precision.
// safety_stock inherits the error.
#[test]
fn proof26_normal_inverse_cdf_refined() {
    rel_close(
        normal_inverse_cdf(0.1).unwrap(),
        -1.281_551_565_544_600_4,
        1e-13,
        "norminv(0.1)",
    );
    rel_close(
        normal_inverse_cdf(0.3).unwrap(),
        -0.524_400_512_708_040_8,
        1e-13,
        "norminv(0.3)",
    );
    rel_close(
        normal_inverse_cdf(1e-6).unwrap(),
        -4.753_424_308_822_899,
        1e-13,
        "norminv(1e-6)",
    );
    rel_close(
        normal_inverse_cdf(0.999_999).unwrap(),
        4.753_424_308_817_088,
        1e-13,
        "norminv(0.999999)",
    );
    rel_close(
        normal_inverse_cdf(1e-12).unwrap(),
        -7.034_483_825_301_132,
        1e-13,
        "norminv(1e-12)",
    );
    rel_close(
        safety_stock(0.95, 10.0).unwrap(),
        16.448_536_269_514_723,
        1e-13,
        "safety_stock(0.95,10)",
    );
}

// digamma/trigamma shifted only to v >= 10 before the
// Bernoulli series; the first omitted term there is
// ~2e-14 absolute (digamma) / ~2.5e-14 (trigamma), which
// is 3e-13 relative at digamma(1.5) where the value
// itself is small.
#[test]
fn proof26_digamma_trigamma_series_truncation() {
    rel_close(
        digamma(1.5).unwrap(),
        0.036_489_973_978_576_52,
        5e-14,
        "digamma(1.5)",
    );
    rel_close(
        trigamma(10.0).unwrap(),
        0.105_166_335_681_685_75,
        1e-14,
        "trigamma(10)",
    );
}

// Bessel J0/J1 power series cancels catastrophically as
// x approaches the series/asymptotic crossover at 20
// (terms peak ~1e7 there): J1(20) was 8.9e-9 relative
// off, J0(18) 8.7e-9. The Hankel expansion just past the
// crossover was also truncated too early (J0(21) 1.3e-10
// relative off).
#[test]
fn proof26_bessel_j_cancellation_and_crossover() {
    rel_close(
        bessel_j0(15.0).unwrap(),
        -0.014_224_472_826_780_773,
        1e-13,
        "J0(15)",
    );
    rel_close(
        bessel_j1(15.0).unwrap(),
        0.205_104_038_613_522_76,
        1e-13,
        "J1(15)",
    );
    rel_close(
        bessel_j0(18.0).unwrap(),
        -0.013_355_805_721_984_111,
        1e-13,
        "J0(18)",
    );
    rel_close(
        bessel_j1(20.0).unwrap(),
        0.066_833_124_175_850_05,
        1e-13,
        "J1(20)",
    );
    rel_close(
        bessel_j0(21.0).unwrap(),
        0.036_579_071_000_862_74,
        1e-13,
        "J0(21)",
    );
    rel_close(
        bessel_j1(21.0).unwrap(),
        0.171_120_272_763_900_1,
        1e-13,
        "J1(21)",
    );
    rel_close(
        bessel_j0(30.0).unwrap(),
        -0.086_367_983_581_040_21,
        1e-13,
        "J0(30)",
    );
    rel_close(
        bessel_j1(30.0).unwrap(),
        -0.118_751_062_616_622_94,
        1e-13,
        "J1(30)",
    );
}

// gamma_pdf's Stirling form (shape >= 32) kept only the
// -1/(12k) term; the omitted +1/(360 k^3) is 8.5e-8
// relative at the shape = 32 threshold. chi_square_pdf
// inherits it.
#[test]
fn proof26_gamma_pdf_stirling_truncation() {
    rel_close(
        gamma_pdf(32.0, 32.0, 1.0).unwrap(),
        0.070_340_287_368_503_17,
        1e-13,
        "gamma_pdf(32,32,1)",
    );
    rel_close(
        chi_square_pdf(64.0, 64.0).unwrap(),
        0.035_170_143_684_251_59,
        1e-13,
        "chi_square_pdf(64,64)",
    );
}

// beta_pdf / f_pdf / the incomplete-beta front factor
// (shapes >= 32) kept Stirling terms through 1/(360 a^3);
// the omitted -1/(1260 a^5) combination is 4.7e-11
// relative at a = b = 32.
#[test]
fn proof26_beta_stirling_fifth_order() {
    rel_close(
        beta_pdf(0.5, 32.0, 32.0).unwrap(),
        6.358_192_239_869_881,
        1e-13,
        "beta_pdf(0.5,32,32)",
    );
    rel_close(
        f_pdf(1.0, 64.0, 64.0).unwrap(),
        1.589_548_059_967_470_3,
        1e-13,
        "f_pdf(1,64,64)",
    );
    rel_close(
        regularized_incomplete_beta(0.4, 32.0, 32.0).unwrap(),
        0.053_690_575_375_953_39,
        1e-13,
        "ibeta(0.4,32,32)",
    );
}

// student_t_pdf's Stirling ratio (df >= 32) stopped at
// 1/(192 z^3), z = df/2; the omitted -1/(640 z^5) is
// 1.5e-9 relative at df = 32.
#[test]
fn proof26_student_t_pdf_stirling_truncation() {
    rel_close(
        student_t_pdf(0.0, 32.0).unwrap(),
        0.395_838_189_690_611,
        1e-13,
        "t_pdf(0,32)",
    );
    rel_close(
        student_t_pdf(2.0, 32.0).unwrap(),
        0.056_689_297_002_494_25,
        1e-13,
        "t_pdf(2,32)",
    );
}

// ln_beta used the raw lgamma difference whenever the
// larger parameter was <= 1e6: at a = b = 500 the three
// lgamma values are ~2600-5700 in magnitude, so their
// f64 spacing alone put beta(500,500) 4.5e-13 relative
// off, and beta(100,100) 1.4e-13 off.
#[test]
fn proof26_beta_function_lgamma_cancellation() {
    rel_close(
        beta_function(500.0, 500.0).unwrap(),
        1.479_901_599_125_610_9e-302,
        1e-13,
        "beta(500,500)",
    );
    rel_close(
        beta_function(100.0, 100.0).unwrap(),
        2.208_760_693_199_502_6e-61,
        1e-13,
        "beta(100,100)",
    );
}

// The large-n binomial PMF's KL/Stirling form kept only
// the 1/(12k) correction: at the k = 32 cell threshold
// the omitted cubic term is 8.5e-8 relative. Below the
// n cap the log-coefficient sum cancelled ~n-magnitude
// terms instead (1.5e-9 relative at n = 100000).
#[test]
fn proof26_binomial_pmf_stirling_and_cancellation() {
    rel_close(
        binomial_pmf(200_000, 32, 0.00016).unwrap(),
        0.070_345_915_262_158_98,
        1e-12,
        "binom_pmf(200000,32,0.00016)",
    );
    rel_close(
        binomial_pmf(100_000, 50_000, 0.5).unwrap(),
        0.002_523_126_214_196_74,
        1e-12,
        "binom_pmf(100000,50000,0.5)",
    );
}

// Same two defects in the negative-binomial PMF: the
// KL/Stirling correction truncation at the k = 32 cell
// (8.5e-8 relative) and the lgamma-difference route
// below the caps (1.1e-11 relative at k = r = 50000).
#[test]
fn proof26_negative_binomial_pmf_accuracy() {
    rel_close(
        negative_binomial_pmf(32, 200_000, 200_000.0 / 200_032.0).unwrap(),
        0.070_334_660_816_002_2,
        1e-12,
        "negbin_pmf(32,200000,p)",
    );
    rel_close(
        negative_binomial_pmf(50_000, 50_000, 0.5).unwrap(),
        0.001_261_563_107_098_37,
        1e-12,
        "negbin_pmf(50000,50000,0.5)",
    );
}

// Same in the hypergeometric PMF: Stirling prefactor
// truncation at 32-count cells (1.6e-7 relative) and
// lgamma-difference ln_choose below the population cap
// (3e-11 relative).
#[test]
fn proof26_hypergeometric_pmf_accuracy() {
    rel_close(
        hypergeometric_pmf(32, 200_000, 100_000, 64).unwrap(),
        0.099_362_653_004_741_73,
        1e-12,
        "hyper_pmf(32,200000,100000,64)",
    );
    rel_close(
        hypergeometric_pmf(5_000, 100_000, 50_000, 10_000).unwrap(),
        0.008_410_229_145_477_203,
        1e-12,
        "hyper_pmf(5000,100000,50000,10000)",
    );
}

// Poisson PMF used the KL/Stirling form only past the
// lambda/k caps; at and below them the direct
// -lambda + k ln lambda - lgamma(k+1) cancelled
// ~k ln k terms at the mode (2.2e-10 relative at
// lambda = k = 100000, 1.5e-11 at 10000).
#[test]
fn proof26_poisson_pmf_mode_cancellation() {
    rel_close(
        poisson_pmf(100_000.0, 100_000).unwrap(),
        0.001_261_565_209_705_300_6,
        1e-12,
        "poisson_pmf(100000,100000)",
    );
    rel_close(
        poisson_pmf(10_000.0, 10_000).unwrap(),
        0.003_989_389_558_962_825_6,
        1e-12,
        "poisson_pmf(10000,10000)",
    );
}

// bivariate_normal_cdf integrated the Abramowitz-Stegun
// normal_cdf_approx (|error| < 1.5e-7, a documented
// approximation for VaR work) under an adaptive Simpson
// tolerance of 1e-11: bvncdf(0,0,0.5) read
// 0.33333333498 instead of exactly 1/3, and the engine's
// bvncdf inherited it.
#[test]
fn proof26_bivariate_normal_cdf_exact_kernel() {
    let third = bivariate_normal_cdf(0.0, 0.0, 0.5).unwrap();
    assert!(
        (third - 1.0 / 3.0).abs() < 1e-12,
        "bvncdf(0,0,0.5)={third:e}"
    );
    let sixth = bivariate_normal_cdf(0.0, 0.0, -0.5).unwrap();
    assert!(
        (sixth - 1.0 / 6.0).abs() < 1e-12,
        "bvncdf(0,0,-0.5)={sixth:e}"
    );
    rel_close(
        bivariate_normal_cdf(1.0, 1.0, 0.0).unwrap(),
        0.707_860_981_737_141,
        1e-12,
        "bvncdf(1,1,0)=Phi(1)^2",
    );
    rel_close(eval("bvncdf(0,0,0.5)"), 1.0 / 3.0, 1e-12, "engine bvncdf");
}

// harmonic_number summed 1/k^p sequentially with no
// compensation: at n = 1e6, p = 1 the accumulated
// rounding was 7.4e-13 absolute (5.1e-14 relative).
#[test]
fn proof26_harmonic_number_compensated() {
    rel_close(
        harmonic_number(1_000_000, 1.0).unwrap(),
        14.392_726_722_865_724,
        1e-14,
        "harmonic_number(1e6,1)",
    );
}

// Gauss rules come from a Jacobi eigensolver that
// stopped at off-diagonal norm <= 1e-14 * (1 + scale):
// at order 100 the Legendre weights summed to
// 2 + 4.1e-14 and the second moment was 4.7e-14 off,
// although the rule is exact for degree 199; the
// Laguerre first moment at order 20 was 1.2e-13 off.
#[test]
fn proof26_gauss_rule_moments() {
    let (x, w) = gauss_legendre(100).unwrap();
    let sum_w: f64 = w.iter().sum();
    assert!((sum_w - 2.0).abs() < 1e-14, "GL100 sum w = {sum_w:e}");
    let m2: f64 = x.iter().zip(&w).map(|(x, w)| w * x * x).sum();
    assert!((m2 - 2.0 / 3.0).abs() < 1e-14, "GL100 m2 = {m2:e}");
    let (x, w) = gauss_laguerre(20).unwrap();
    let m1: f64 = x.iter().zip(&w).map(|(x, w)| w * x).sum();
    assert!((m1 - 1.0).abs() < 1e-14, "Laguerre20 m1 = {m1:e}");
}

// gamma() exponentiated the f64 lgamma: at x = 170 the
// log value is ~701, whose f64 spacing is 1.1e-13, so
// gamma(170) landed 1.6e-13 relative off no matter how
// accurate the Lanczos sum was.
#[test]
fn proof26_gamma_large_argument() {
    rel_close(
        eval("gamma(170)"),
        4.269_068_009_004_705_3e304,
        1e-14,
        "gamma(170)",
    );
    rel_close(
        eval("gamma(150)"),
        3.808_922_637_630_569_7e260,
        1e-14,
        "gamma(150)",
    );
    rel_close(
        eval("gamma(20.5)"),
        5.406_242_982_335_075e17,
        1e-14,
        "gamma(20.5)",
    );
}
