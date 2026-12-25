//! Proof/depth round 31: hostile and false-ready inputs.
//! Every fix is reproduced by a failing test here first.
//! Expectations are exact/mpmath at represented f64 inputs.

#![cfg(test)]

use crate::analysis::*;
use crate::applied::*;
use crate::leap10::*;
use crate::leap14::*;
use crate::leap18::*;
use crate::leap20::*;

fn rel_close(got: f64, want: f64, rel: f64, what: &str) {
    assert!(
        (got - want).abs() <= rel * want.abs().max(1e-300),
        "{what}: got {got:e}, want {want:e} (rel tol {rel:e})"
    );
}

// Gamma Wilson-Hilferty switch at a >= 1e7 (proof30
// chief-call): the cube-root normal approximation was
// 5.4e-9 relative off at a = 2e7, 5.5e-9 at 1e8, and
// still 4.4e-14 at a = 1e12.
#[test]
fn proof31_gamma_wh_center() {
    rel_close(
        regularized_gamma_p(2e7, 2e7 - 10_000.0).unwrap(),
        0.012_663_895_814_131_887,
        2e-15,
        "P(2e7, a-1e4)",
    );
    rel_close(
        regularized_gamma_q(1e8, 1e8 + 30_000.0).unwrap(),
        0.001_351_080_101_601_957_6,
        2e-15,
        "Q(1e8, a+3e4)",
    );
    rel_close(
        regularized_gamma_p(1e9, 1e9 - 100_000.0).unwrap(),
        0.000_782_446_139_962_783_5,
        2e-15,
        "P(1e9, a-1e5)",
    );
    rel_close(
        regularized_gamma_p(1e12, 1e12 - 2e6).unwrap(),
        0.022_750_077_957_185_7,
        2e-15,
        "P(1e12, a-2e6)",
    );
}

// WH in the far tail: at z = +-9, a = 1e7 both tails
// were ~6e-6 relative off (the cube-root rate function
// departs from the gamma rate by z^4/a in the log tail).
#[test]
fn proof31_gamma_wh_tail() {
    let s = (1e7f64).sqrt();
    rel_close(
        regularized_gamma_p(1e7, 1e7 - 9.0 * s).unwrap(),
        1.044_975_496_115_938_2e-19,
        2e-15,
        "P(1e7, z=-9)",
    );
    rel_close(
        regularized_gamma_q(1e7, 1e7 + 9.0 * s).unwrap(),
        1.218_491_728_027_542_6e-19,
        2e-15,
        "Q(1e7, z=9)",
    );
}

// gamma_cdf / chi_square_cdf / poisson_cdf inherit the
// WH kernel at large shape.
#[test]
fn proof31_gamma_wh_inherited() {
    rel_close(
        gamma_cdf(2e7 - 10_000.0, 2e7, 1.0).unwrap(),
        0.012_663_895_814_131_887,
        2e-15,
        "gamma cdf shape 2e7",
    );
    rel_close(
        chi_square_cdf(4e7 - 20_000.0, 4e7).unwrap(),
        0.012_663_895_814_131_887,
        2e-15,
        "chi2 cdf df 4e7",
    );
    rel_close(
        poisson_cdf(2e7, 19_990_000).unwrap(),
        0.012_672_438_414_907_944,
        2e-15,
        "poisson cdf lambda 2e7",
    );
}

// chi_square_quantile bisects on the WH CDF: at
// df = 2e7 both 0.1% tails were 5.9e-12 relative off.
#[test]
fn proof31_chi_square_quantile_large() {
    rel_close(
        chi_square_quantile(0.001, 2e7).unwrap(),
        19_980_461.354_378_926,
        2e-15,
        "chi2 q0.001 df2e7",
    );
    rel_close(
        chi_square_quantile(0.999, 2e7).unwrap(),
        20_019_550.045_001_855,
        2e-15,
        "chi2 q0.999 df2e7",
    );
}

// Incomplete-beta Edgeworth switch at min shape >= 1e8:
// its variance used a+b instead of a+b+1 (sd 2.5e-9
// relative off at a = b = 1e8, CDF 2.2e-8 off), and the
// truncated expansion itself was 2e-12 off in the
// a = b = 1e13 tail.
#[test]
fn proof31_ibeta_edgeworth_center() {
    rel_close(
        beta_cdf(0.4999, 1e8, 1e8).unwrap(),
        0.002_338_867_309_689_789_2,
        2e-15,
        "beta cdf 1e8",
    );
    rel_close(
        beta_cdf(0.49999, 1e9, 1e9).unwrap(),
        0.185_546_684_767_089_25,
        2e-15,
        "beta cdf 1e9",
    );
    rel_close(
        regularized_incomplete_beta(0.499999, 1e13, 1e13).unwrap(),
        1.872_048_696_007_665_5e-19,
        2e-15,
        "ibeta tail 1e13",
    );
    rel_close(
        beta_cdf(0.499999, 1e12, 1e12).unwrap(),
        0.002_338_867_491_058_504_6,
        2e-15,
        "beta cdf 1e12",
    );
}

// Edgeworth tail/asymmetry: z = -9 at a = b = 1e8 was
// 2.1e-7 relative off, an asymmetric (1e8, 2e8) centre
// 6.8e-9, and f_cdf at df = 1e12 5.6e-11 (through
// ibeta, plus its density-correction gap measured
// against the exact complement instead of the f64
// point the kernel evaluates).
#[test]
fn proof31_ibeta_edgeworth_tail_asym() {
    let x = 0.5 - 9.0 * (0.25f64 / 2e8).sqrt();
    rel_close(
        beta_cdf(x, 1e8, 1e8).unwrap(),
        1.128_579_154_196_200_9e-19,
        2e-15,
        "beta tail z=-9 1e8",
    );
    rel_close(
        beta_cdf(1.0 / 3.0 - 0.00005, 1e8, 2e8).unwrap(),
        0.033_093_904_431_026_575,
        2e-15,
        "beta asym 1e8/2e8",
    );
    rel_close(
        f_cdf(1.000001, 1e12, 1e12).unwrap(),
        0.691_462_373_243_205_3,
        2e-15,
        "F cdf df 1e12",
    );
}

// beta_pdf/gamma_pdf DD log-density bands end at shape
// 1e12 (proof30 chief-call): the f64 Stirling/KL forms
// past them were 1.6e-15..6.1e-15 relative off, and
// chi_square_pdf (through gamma_pdf) 2.0e-15.
#[test]
fn proof31_beta_gamma_pdf_past_band() {
    rel_close(
        beta_pdf(0.5, 1e13, 1e13).unwrap(),
        3_568_248.232_305_497_6,
        5e-16,
        "beta pdf 1e13",
    );
    rel_close(
        beta_pdf(0.5, 1e15, 1e15).unwrap(),
        35_682_482.323_055_418,
        5e-16,
        "beta pdf 1e15",
    );
    rel_close(
        beta_pdf(0.5000001, 1e13, 1e13).unwrap(),
        2_391_868.320_352_865_4,
        5e-16,
        "beta pdf off-centre 1e13",
    );
    rel_close(
        gamma_pdf(1e15, 1e15, 1.0).unwrap(),
        1.261_566_261_010_079_9e-8,
        5e-16,
        "gamma pdf 1e15",
    );
    rel_close(
        chi_square_pdf(1e13, 1e13).unwrap(),
        8.920_620_580_763_707e-8,
        5e-16,
        "chi2 pdf 1e13",
    );
}

// student_t_pdf DD band ends at df = 1e12 (5.8e-15 off
// at 1e13) and f_pdf's DD band at df = 2e6 (6.5e-16 off
// at df = 1e13).
#[test]
fn proof31_t_f_pdf_past_band() {
    rel_close(
        student_t_pdf(3.0, 1e13).unwrap(),
        0.004_431_848_411_944_877,
        5e-16,
        "t pdf df 1e13",
    );
    rel_close(
        f_pdf(1.000001, 1e13, 1e13).unwrap(),
        180_722.437_885_841_79,
        5e-16,
        "F pdf df 1e13",
    );
}

// ibeta with one small shape and the other past 1e6
// still used the f64 small-shape front expansions
// (proof30 chief-call): 2.4e-15..3.9e-15 relative off
// at the mean.
#[test]
fn proof31_ibeta_small_large_front() {
    rel_close(
        regularized_incomplete_beta(2.0 / 2_000_002.0, 2.0, 2e6).unwrap(),
        0.593_994_014_954_946_4,
        2e-15,
        "ibeta (2, 2e6) mean",
    );
    rel_close(
        regularized_incomplete_beta(1.0 - 2.0 / 2_000_002.0, 2e6, 2.0).unwrap(),
        0.406_005_985_018_052_9,
        2e-15,
        "ibeta (2e6, 2) mean",
    );
    rel_close(
        regularized_incomplete_beta(2.0 / 2_000_000_002.0, 2.0, 2e9).unwrap(),
        0.593_994_150_154_826_6,
        2e-15,
        "ibeta (2, 2e9) mean",
    );
}

// bivariate_normal_cdf far tails: the Simpson eps floor
// of 1e-25 capped (-8, 0) at 1.2e-8 relative and
// (-8, -8) at 4.0e-7; (-6, -6, 0.9) was 4.9e-14 off
// through the f64 integrand.
#[test]
fn proof31_bvn_far_tail() {
    rel_close(
        bivariate_normal_cdf(-6.0, -6.0, 0.9).unwrap(),
        1.558_384_249_825_982_9e-10,
        2e-15,
        "bvn(-6,-6,0.9)",
    );
    rel_close(
        bivariate_normal_cdf(-8.0, 0.0, 0.5).unwrap(),
        6.220_951_630_969_041e-16,
        2e-15,
        "bvn(-8,0,0.5)",
    );
    rel_close(
        bivariate_normal_cdf(-8.0, -8.0, 0.5).unwrap(),
        1.788_660_548_590_185_2e-21,
        2e-15,
        "bvn(-8,-8,0.5)",
    );
}

// BVN integration truncated at x = -10 and refused
// h <= -10 outright: (-9.9, 0, 0) read 35% low against
// the exact Phi(-9.9)/2, and (-10, -10, 0.5) read 0
// against 4.4e-32.
#[test]
fn proof31_bvn_truncation() {
    rel_close(
        bivariate_normal_cdf(-9.9, 0.0, 0.0).unwrap(),
        1.040_687_609_746_603e-23,
        2e-15,
        "bvn(-9.9,0,0)",
    );
    rel_close(
        bivariate_normal_cdf(0.0, -9.9, 0.0).unwrap(),
        1.040_687_609_746_603e-23,
        2e-15,
        "bvn(0,-9.9,0)",
    );
    rel_close(
        bivariate_normal_cdf(-10.0, -10.0, 0.5).unwrap(),
        4.416_978_231_552_920_4e-32,
        2e-15,
        "bvn(-10,-10,0.5)",
    );
}

// apr_with_fees bisected on the f64 PV: a $1 fee on a
// near-zero-rate loan implies APR ~6.7e-5%, which came
// back 3.2e-12 relative off.
#[test]
fn proof31_apr_with_fees_tiny() {
    rel_close(
        apr_with_fees(100_000.0, 1e-7, 360, 1.0).unwrap(),
        6.658_243_924_160_581e-5,
        2e-14,
        "apr tiny fee",
    );
}

// graduated_initial_payment summed 360 discounted
// payments in f64: 3.9e-15 relative off.
#[test]
fn proof31_graduated_payment_sum() {
    rel_close(
        graduated_initial_payment(100_000.0, 5.0, 360, 3.0).unwrap(),
        377.356_905_909_893_96,
        5e-16,
        "graduated initial",
    );
}

// kupiec_lr formed both log-likelihoods in f64: the
// ~-12.9-magnitude terms cancel to the statistic and
// put it 2.0e-15 relative off (1.0e-15 at x = 0).
#[test]
fn proof31_kupiec_lr_cancellation() {
    rel_close(
        kupiec_lr(10, 250, 0.99).unwrap(),
        12.955_491_062_356_029,
        5e-16,
        "kupiec 10/250",
    );
    rel_close(
        kupiec_lr(0, 250, 0.99).unwrap(),
        5.025_167_926_750_725,
        5e-16,
        "kupiec 0/250",
    );
}

// kepler_solve_elliptic stopped at an absolute 1e-15
// bracket: E ~ 1e-4 came back 3.7e-14 relative off,
// and the e -> 1 case 5.2e-15.
#[test]
fn proof31_kepler_bracket() {
    rel_close(
        kepler_solve_elliptic(1e-6, 0.99).unwrap(),
        9.999_998_350_000_808e-5,
        2e-15,
        "kepler small M",
    );
    rel_close(
        kepler_solve_elliptic(0.001, 0.999999).unwrap(),
        0.181_801_231_005_931_04,
        2e-15,
        "kepler e->1",
    );
}

// erlang_b recurrence in f64 over 1010 servers:
// 1.3e-15 relative off.
#[test]
fn proof31_erlang_b_recurrence() {
    rel_close(
        erlang_b(1000.0, 1010).unwrap(),
        0.018_900_174_843_255_54,
        5e-16,
        "erlang B(1000,1010)",
    );
}
