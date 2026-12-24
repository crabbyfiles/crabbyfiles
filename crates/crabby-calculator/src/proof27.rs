//! Proof/depth round 27: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::analysis::*;
use crate::applied::*;
use crate::leap19::{cosine_integral, fresnel_c, fresnel_s};

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}

// The large-df student_t_cdf expansion used the
// Cornish-Fisher *quantile* polynomials for g2/g3 in
// F(t) = Phi(t) - phi(t)[g1/df + g2/df^2 + g3/df^3]:
// the CDF coefficients are instead
// g2 = (3t^7 - 7t^5 - 5t^3 - 3t)/96 and
// g3 = (t^11 - 11t^9 + 14t^7 + 6t^5 - 3t^3 - 15t)/384.
// At df = 1e6 (the switch) the CDF was 9e-14 absolute
// off at t = 1, 3e-6 relative in the t = -10 tail, and
// student_t_inverse_cdf inherited 2.9e-10 relative.
#[test]
fn proof27_student_t_cdf_large_df_coefficients() {
    rel_close(
        student_t_cdf(1.0, 1e6).unwrap(),
        0.841_344_625_083_210_9,
        2e-15,
        "t_cdf(1,1e6)",
    );
    rel_close(
        student_t_cdf(2.0, 1e6).unwrap(),
        0.977_249_733_074_340_4,
        2e-15,
        "t_cdf(2,1e6)",
    );
    rel_close(
        student_t_cdf(-4.75, 1e6).unwrap(),
        1.017_223_978_199_739_4e-6,
        1e-12,
        "t_cdf(-4.75,1e6)",
    );
    rel_close(
        student_t_cdf(-10.0, 1e6).unwrap(),
        7.639_305_384_089_125e-24,
        1e-12,
        "t_cdf(-10,1e6)",
    );
    rel_close(
        student_t_inverse_cdf(0.999_999, 1e6).unwrap(),
        4.753_452_348_273_869,
        1e-12,
        "t_inv(0.999999,1e6)",
    );
}

// regularized_gamma_p/q formed the front factor as
// exp(-x + a ln x - lgamma(a[+1])) in f64 for a < 256:
// at a = x = 100 the cancelling terms are ~360 in
// magnitude, so the f64 spacing of the log alone put
// P(100,100) 1.6e-13 relative off (the Stirling-combined
// form only engaged at a >= 256). Poisson CDF inherits
// it through Q.
#[test]
fn proof27_gamma_front_factor_cancellation() {
    rel_close(
        regularized_gamma_p(100.0, 100.0).unwrap(),
        0.513_298_798_279_148_7,
        1e-14,
        "gamma_p(100,100)",
    );
    rel_close(
        regularized_gamma_p(100.0, 90.0).unwrap(),
        0.158_220_989_186_430_17,
        1e-14,
        "gamma_p(100,90)",
    );
    rel_close(
        regularized_gamma_q(100.0, 110.0).unwrap(),
        0.158_278_670_060_087_1,
        1e-14,
        "gamma_q(100,110)",
    );
    rel_close(
        regularized_gamma_p(50.0, 50.0).unwrap(),
        0.518_808_315_472_043_3,
        2e-15,
        "gamma_p(50,50)",
    );
    rel_close(
        poisson_cdf(200.0, 180).unwrap(),
        0.082_228_904_836_609_71,
        1e-14,
        "poisson_cdf(200,180)",
    );
}

// The incomplete-beta front factor has the same two
// defects: the Stirling correction stopped at the
// quintic term (omitted septic combination is 3.5e-14
// relative at a = b = 32), and for one moderate shape
// the f64 log front factor cancels ~460-magnitude
// terms (ibeta(0.01,100,2) was 7e-14 relative off,
// ibeta(0.3,500,500) 8.6e-14).
#[test]
fn proof27_ibeta_front_factor_accuracy() {
    rel_close(
        regularized_incomplete_beta(0.1, 32.0, 32.0).unwrap(),
        3.900_188_422_780_808_4e-16,
        1e-14,
        "ibeta(0.1,32,32)",
    );
    rel_close(
        regularized_incomplete_beta(0.4, 32.0, 32.0).unwrap(),
        0.053_690_575_375_953_43,
        1e-14,
        "ibeta(0.4,32,32)",
    );
    rel_close(
        regularized_incomplete_beta(0.01, 100.0, 2.0).unwrap(),
        1.000_000_000_000_002e-198,
        1e-14,
        "ibeta(0.01,100,2)",
    );
    rel_close(
        regularized_incomplete_beta(0.3, 500.0, 500.0).unwrap(),
        4.326_513_207_169_085e-40,
        1e-14,
        "ibeta(0.3,500,500)",
    );
}

// Stirling forms in the beta/gamma/F pdfs stopped at
// the quintic correction: the omitted septic term is
// 1.7e-14 relative at shape 32 (gamma_pdf) and the
// omitted septic combination 3.4e-14 at a = b = 32
// (beta_pdf, f_pdf). Just below the shape-32 switch
// the raw lgamma difference cancelled instead
// (beta_pdf(0.5,31,31) 4.7e-14 off, f_pdf(1,62,62)
// 5.1e-14, gamma_pdf(20,20,1) 4.6e-15).
#[test]
fn proof27_pdf_stirling_septic_and_threshold() {
    rel_close(
        gamma_pdf(32.0, 32.0, 1.0).unwrap(),
        0.070_340_287_368_503_17,
        2e-15,
        "gamma_pdf(32,32,1)",
    );
    rel_close(
        gamma_pdf(20.0, 20.0, 1.0).unwrap(),
        0.088_835_317_392_085_22,
        1e-15,
        "gamma_pdf(20,20,1)",
    );
    rel_close(
        beta_pdf(0.5, 32.0, 32.0).unwrap(),
        6.358_192_239_869_881,
        2e-15,
        "beta_pdf(0.5,32,32)",
    );
    rel_close(
        beta_pdf(0.5, 31.0, 31.0).unwrap(),
        6.257_268_553_522_74,
        2e-15,
        "beta_pdf(0.5,31,31)",
    );
    rel_close(
        beta_pdf(0.5, 20.0, 20.0).unwrap(),
        5.014_827_504_783_17,
        2e-15,
        "beta_pdf(0.5,20,20)",
    );
    rel_close(
        f_pdf(1.0, 64.0, 64.0).unwrap(),
        1.589_548_059_967_470_3,
        2e-15,
        "f_pdf(1,64,64)",
    );
    rel_close(
        f_pdf(1.0, 62.0, 62.0).unwrap(),
        1.564_317_138_380_685_1,
        2e-15,
        "f_pdf(1,62,62)",
    );
}

// ln_beta used the raw lgamma difference below the
// shape-32 Stirling switch: beta(31,31) was 4.9e-14
// relative off and beta(20,20) 1.4e-14, from the f64
// spacing of the ~70-magnitude lgamma values alone.
#[test]
fn proof27_beta_function_below_stirling_switch() {
    rel_close(
        beta_function(31.0, 31.0).unwrap(),
        1.386_166_712_470_88e-19,
        2e-15,
        "beta(31,31)",
    );
    rel_close(
        beta_function(20.0, 20.0).unwrap(),
        7.254_444_551_924_844e-13,
        2e-15,
        "beta(20,20)",
    );
}

// student_t_pdf's Stirling ratio (df >= 32, z = df/2)
// stopped at +17/(14336 z^7); the next term
// -31/(18432 z^9) is 2.4e-14 relative at df = 32.
#[test]
fn proof27_student_t_pdf_stirling_next_term() {
    rel_close(
        student_t_pdf(0.0, 32.0).unwrap(),
        0.395_838_189_690_611,
        2e-15,
        "t_pdf(0,32)",
    );
    rel_close(
        student_t_pdf(2.0, 32.0).unwrap(),
        0.056_689_297_002_494_25,
        2e-15,
        "t_pdf(2,32)",
    );
}

// The KL/Stirling PMF corrections (binomial, Poisson,
// negative-binomial, hypergeometric) stopped at the
// quintic term: at the 32-count cell threshold the
// omitted septic term is 1.7e-14 relative (3.4e-14
// for the hypergeometric's three-factor combination).
#[test]
fn proof27_pmf_stirling_septic() {
    rel_close(
        binomial_pmf(200_000, 32, 0.00016).unwrap(),
        0.070_345_915_262_158_98,
        2e-15,
        "binom_pmf(200000,32,0.00016)",
    );
    rel_close(
        poisson_pmf(32.0, 32).unwrap(),
        0.070_340_287_368_503_17,
        2e-15,
        "poisson_pmf(32,32)",
    );
    rel_close(
        negative_binomial_pmf(32, 200_000, 200_000.0 / 200_032.0).unwrap(),
        0.070_334_660_816_002_2,
        2e-15,
        "negbin_pmf(32,200000,p)",
    );
    rel_close(
        hypergeometric_pmf(32, 200_000, 100_000, 64).unwrap(),
        0.099_362_653_004_741_73,
        2e-15,
        "hyper_pmf(32,200000,100000,64)",
    );
}

// zeta(s) for s < 1 summed Euler-Maclaurin in f64:
// the direct sum (~40 at s = 0.1) cancels the integral
// term (~-44) down to -0.6, so accumulated rounding
// put zeta(0.1) 1.6e-14 relative off. The eta route
// zeta = eta/(1 - 2^(1-s)) has no such cancellation.
#[test]
fn proof27_zeta_below_one_cancellation() {
    rel_close(
        zeta(0.1).unwrap(),
        -0.603_037_519_856_241_7,
        1e-15,
        "zeta(0.1)",
    );
    rel_close(
        zeta(0.01).unwrap(),
        -0.509_290_714_039_839_9,
        1e-15,
        "zeta(0.01)",
    );
}

// digamma shifts to v >= 20 and adds the Bernoulli
// series in f64: at x = 1.5 the recurrence sum (~-2.9)
// cancels the series (~2.97) down to 0.036, so the
// result was 3.7e-16 absolute (1e-14 relative) off;
// the reflection route at x = -0.5 inherits it.
#[test]
fn proof27_digamma_cancellation() {
    rel_close(
        digamma(1.5).unwrap(),
        0.036_489_973_978_576_52,
        3e-16,
        "digamma(1.5)",
    );
    rel_close(
        digamma(-0.5).unwrap(),
        0.036_489_973_978_576_52,
        3e-16,
        "digamma(-0.5)",
    );
}

// Fresnel C/S on (0, 50] summed up to 60k Gauss panels
// with no compensation: at x = 50 the accumulated
// rounding was 1.4e-14 absolute.
#[test]
fn proof27_fresnel_quadrature_compensated() {
    rel_close(
        fresnel_c(50.0).unwrap(),
        0.499_999_189_430_728,
        4e-15,
        "fresnel_c(50)",
    );
    rel_close(
        fresnel_s(50.0).unwrap(),
        0.493_633_802_585_938_74,
        4e-15,
        "fresnel_s(50)",
    );
    rel_close(
        fresnel_s(30.0).unwrap(),
        0.489_389_674_442_193_8,
        4e-15,
        "fresnel_s(30)",
    );
}

// Ci(x) series at the x = 8 switch cancels terms of
// magnitude ~30 down to 0.12 (2.4e-14 relative off),
// and the adaptive-Simpson regime's 1e-15-per-piece
// tolerance left Ci(30) 9.6e-16 absolute off.
#[test]
fn proof27_cosine_integral_accuracy() {
    rel_close(
        cosine_integral(8.0).unwrap(),
        0.122_433_882_532_009_56,
        4e-15,
        "ci(8)",
    );
    rel_close(
        cosine_integral(30.0).unwrap(),
        -0.033_032_417_282_071_14,
        4e-15,
        "ci(30)",
    );
}
