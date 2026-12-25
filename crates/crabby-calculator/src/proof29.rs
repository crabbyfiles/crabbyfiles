//! Proof/depth round 29: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::analysis::*;
use crate::applied::*;
use crate::leap19::*;
use crate::leap8::*;

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}

// Near the branch point x = -1/e the Halley iteration in
// f64 cannot resolve w: f = w e^w - x cancels to ~1e-16
// absolute while dw/dx ~ 1/sqrt(2(ex+1)) amplifies it.
// At x = -1/e + 1e-12 both branches were 3.5e-11 relative
// off.
#[test]
fn proof29_lambert_branch_point() {
    let x = -0.367_879_441_171_442_33 + 1e-12;
    rel_close(
        lambert_w(x).unwrap(),
        -0.999_997_668_398_110_6,
        2e-15,
        "W0 near -1/e",
    );
    rel_close(
        lambert_w_branch(x, -1).unwrap(),
        -1.000_002_331_605_513_8,
        2e-15,
        "W-1 near -1/e",
    );
}

// cagr formed ln(end) - ln(begin) in f64: at end/begin
// within 1e-9 of 1 the logs (~4.6) cancel and the result
// was 7.5e-7 relative off.
#[test]
fn proof29_cagr_tiny_growth() {
    rel_close(
        cagr(100.0, 100.000_000_1, 10.0).unwrap(),
        9.999_999_401_818_239e-11,
        2e-15,
        "cagr tiny",
    );
}

// irr bisected to an absolute 1e-12 bracket: a true rate
// of 1e-9 came back 1.3e-4 relative off, and even the
// textbook 10% case was 3.6e-13 relative off.
#[test]
fn proof29_irr_bracket_tolerance() {
    rel_close(
        irr(&[-1000.0, 1000.000_001]).unwrap(),
        9.999_999_974_752_428e-10,
        2e-13,
        "irr tiny",
    );
    rel_close(
        irr(&[-1000.0, 0.0, 0.0, 1331.0]).unwrap(),
        0.1,
        2e-14,
        "irr 10%",
    );
}

// loan total_interest = total_paid - principal cancels
// ~8 digits at a 1e-7% rate: 2.2e-9 relative off.
#[test]
fn proof29_loan_total_interest_tiny_rate() {
    let l = loan(100_000.0, 1e-7, 360).unwrap();
    rel_close(
        l.total_interest,
        0.001_504_166_674_166_608_7,
        2e-14,
        "loan interest tiny rate",
    );
    rel_close(
        l.monthly_payment,
        277.777_781_956_018_54,
        2e-15,
        "loan payment tiny rate",
    );
}

// The Black-Scholes small-total-vol difference form
// Simpson-integrated the CDF difference with 64 panels:
// at s = 0.2, d ~ 3.7 the pdf curvature over the panel
// width put a deep-OTM put 6.8e-10 relative off.
#[test]
fn proof29_black_scholes_otm_put_simpson() {
    let q = black_scholes(OptionKind::Put, 100.0, 50.0, 0.05, 0.2, 1.0).unwrap();
    rel_close(q.price, 0.000_333_342_197_556_605_9, 2e-14, "BS put OTM");
}

// implied_volatility stopped at a 1e-12 relative bracket:
// vol 0.2 came back 1.3e-12 relative off.
#[test]
fn proof29_implied_volatility_bracket() {
    rel_close(
        implied_volatility(
            OptionKind::Call,
            10.450_583_572_185_565,
            100.0,
            100.0,
            0.05,
            1.0,
        )
        .unwrap(),
        0.2,
        2e-14,
        "implied vol",
    );
}

// npv Horner in ScaledFloat (f64 mantissa): 10,000 level
// flows at 1e-4 accumulated 4.1e-14 relative error.
#[test]
fn proof29_npv_long_horner() {
    rel_close(
        npv(0.0001, &vec![100.0; 10_000]).unwrap(),
        632_165.375_839_438_5,
        2e-15,
        "npv long",
    );
}

// bond_analytics summed 360 discounted cash flows in
// ScaledFloat (f64 mantissa): price 5.3e-15, duration
// 3.6e-15, convexity 8.6e-15 relative off near par.
#[test]
fn proof29_bond_analytics_sum() {
    let b = bond_analytics(0.05, 0.050_000_000_1, 360, 2).unwrap();
    rel_close(b.price, 99.999_999_800_027_58, 2e-15, "bond price");
    rel_close(
        b.macaulay_duration,
        20.497_174_024_112_01,
        2e-15,
        "bond duration",
    );
    rel_close(b.convexity, 798.921_400_441_017_7, 2e-15, "bond convexity");
}

// geometric_mean averaged f64 logs: ln(1e300) ~ 690.8 has
// f64 spacing 1.1e-13, so [1e300, 1e300, 1e-300] was
// 1.8e-14 relative off.
#[test]
fn proof29_geometric_mean_log_cancellation() {
    rel_close(
        geometric_mean(&[1e300, 1e300, 1e-300]).unwrap(),
        1e100,
        2e-15,
        "geometric mean extremes",
    );
}

// poisson_cdf at lambda = 1e4: the starting PMF's f64
// log form cancels ~100-magnitude terms (kf ln(lambda/kf)
// against lambda-kf) and the recurrence sum is f64:
// 1.2e-14 relative off below the mean.
#[test]
fn proof29_poisson_cdf_large_lambda() {
    rel_close(
        poisson_cdf(10_000.0, 9900).unwrap(),
        0.159_871_182_245_283_74,
        2e-15,
        "poisson cdf below mean",
    );
    rel_close(
        poisson_cdf(10_000.0, 10_100).unwrap(),
        0.842_548_575_635_169_5,
        2e-15,
        "poisson cdf above mean",
    );
}

// binomial_cdf at n = 1e5: the KL/Stirling starting PMF
// and the recurrence sum are f64: 7e-15 / 9.7e-15
// relative off either side of the mode.
#[test]
fn proof29_binomial_cdf_large_n() {
    rel_close(
        binomial_cdf(100_000, 49_900, 0.5).unwrap(),
        0.264_578_647_040_096_6,
        2e-15,
        "binomial cdf below mode",
    );
    rel_close(
        binomial_cdf(100_000, 50_100, 0.5).unwrap(),
        0.737_487_117_841_434_6,
        2e-15,
        "binomial cdf above mode",
    );
}

// negative_binomial_cdf routes through the incomplete
// beta continued fraction in f64: 4.3e-15 relative off
// at r = k = 1e4, p = 1/2.
#[test]
fn proof29_negative_binomial_cdf_beta_cf() {
    rel_close(
        negative_binomial_cdf(10_000, 10_000, 0.5).unwrap(),
        0.502_820_912_656_110_2,
        2e-15,
        "negbin cdf",
    );
}

// student_t_pdf at df = 1e5: the f64 Stirling log-density
// (ln1p(t^2/df) amplified by df/2) was 1.8e-15 relative
// off; student_t_cdf via the beta CF was 2.2e-15 off.
#[test]
fn proof29_student_t_large_df() {
    rel_close(
        student_t_pdf(3.0, 100_000.0).unwrap(),
        0.004_432_535_356_805_863,
        5e-16,
        "t pdf df=1e5",
    );
    rel_close(
        student_t_cdf(3.0, 100_000.0).unwrap(),
        0.998_649_769_557_967_7,
        5e-16,
        "t cdf df=1e5",
    );
}

// regularized_gamma_q: the continued fraction runs in
// f64 (Q(1000,1100) 1.2e-15 off) and below shape 32 the
// front factor is f64 too (Q(1/2,50) 3.7e-15 off).
#[test]
fn proof29_gamma_q_cf_and_front() {
    rel_close(
        regularized_gamma_q(0.5, 50.0).unwrap(),
        1.523_970_604_832_105e-23,
        2e-15,
        "Q(1/2,50)",
    );
    rel_close(
        regularized_gamma_q(1000.0, 1100.0).unwrap(),
        0.001_059_323_253_929_977_3,
        2e-15,
        "Q(1000,1100)",
    );
}

// circle_segment_area's small-theta series stopped at
// the theta^5 term: at theta = 1e-3 the omitted theta^7
// term is 1.2e-15 relative.
#[test]
fn proof29_circle_segment_series() {
    rel_close(
        circle_segment_area(100.0, 0.001).unwrap(),
        8.333_332_916_666_677e-7,
        2e-15,
        "segment theta=1e-3",
    );
    rel_close(
        circle_segment_area(100.0, 0.005).unwrap(),
        0.000_104_166_536_458_410_85,
        2e-15,
        "segment theta=5e-3",
    );
}

// bessel_i0 at x = 700 (series/asymptotic in f64) was
// 2.1e-15 relative off; spherical_bessel_j upward
// recurrence at n = 10, x = 100 was 2.0e-15 off.
#[test]
fn proof29_bessel_large_argument() {
    rel_close(
        bessel_i0(700.0).unwrap(),
        1.529_593_347_671_873_7e302,
        5e-16,
        "I0(700)",
    );
    rel_close(
        spherical_bessel_j(10, 100.0).unwrap(),
        -0.000_195_657_859_713_429_01,
        5e-16,
        "j10(100)",
    );
}
