//! Leap-23 depth: fluid and hydraulic timing (Reynolds
//! number and flow regime, pipe transit and residence times,
//! Torricelli draining and orifice flow, Darcy-Weisbach and
//! Hagen-Poiseuille head loss with Haaland/Swamee-Jain/
//! Colebrook friction factors, Manning and Chezy open
//! channels, weirs, venturi/pitot metering, water-hammer
//! wave speed and the Joukowsky surge, vortex shedding);
//! diffusion and separation timing (Fick flux, Einstein
//! mean-squared displacement in 1/2/3 dimensions,
//! Stokes-Einstein and rotational diffusion, membrane lag
//! time and osmotic pressure, Stokes sedimentation,
//! centrifuge RCF and Svedberg pelleting, electrophoretic
//! migration, chromatography retention/selectivity/plate
//! number/resolution with the van Deemter optimum, kinetic
//! theory speeds and Knudsen diffusion); chemical and
//! enzyme kinetics (integrated zero/first/second/nth-order
//! rate laws and half-lives, consecutive and reversible and
//! parallel reactions, Eyring transition-state rates,
//! Michaelis-Menten rates with the integrated equation
//! solved both ways, competitive/noncompetitive/
//! uncompetitive inhibition, Cheng-Prusoff, Hill response,
//! van't Hoff equilibrium shifts, Beer-Lambert); population
//! and epidemic dynamics (exponential/logistic/Gompertz
//! growth, Lotka-Volterra period, Euler-Lotka generation
//! time, SIR/SEIR integration with final-size, peak and
//! herd-threshold results, branching-process extinction,
//! Gompertz-Makeham mortality, Wright-Fisher drift,
//! selection sweeps, Hardy-Weinberg and coalescent times);
//! astrophysical timescales (gravitational-wave chirp mass,
//! inspiral time/frequency/separation and strain, ISCO and
//! photon sphere, Hawking temperature and evaporation,
//! Eddington and Salpeter accretion, free-fall/Jeans/
//! Kelvin-Helmholtz/cooling times, Bondi accretion, Roche
//! and Hill radii, synchrotron/inverse-Compton cooling,
//! gyro/plasma/Alfven scales); and geophysical wave timing
//! (seismic P/S travel and S-P distance, elastic moduli
//! from wave speeds, Gutenberg-Richter recurrence, Omori
//! aftershocks, moment/energy/stress-drop, tsunami and
//! ocean-wave dispersion with a solved wavenumber, seiche
//! periods, Coriolis/inertial/Foucault periods, Rossby and
//! Ekman scales, consolidation and groundwater travel,
//! Brunt-Vaisala period and geostrophic wind).
//!
//! Earlier leaps covered none of these: Leap-22 did
//! pharmacokinetic compartments (not chemical reaction
//! orders or enzyme kinetics), thermal diffusion lengths
//! (not mass diffusion, sedimentation or chromatography),
//! and batteries; Leap-22b did acoustics and radar/sonar
//! ranging (not seismic, tsunami or ocean-wave dispersion);
//! Leap-21 did pulsar spin-down and cosmology (not
//! gravitational-wave inspiral or Hawking evaporation);
//! Leap-20 did relativity and orbital transfers; Leap-18
//! did flow-shop scheduling and periodograms. No earlier
//! leap did hydraulics, population/epidemic dynamics, or
//! population genetics.
//!
//! Everything is pure and deterministic: callers pass
//! physical parameters in SI units (stated per function
//! where a conventional unit such as Svedbergs, RCF, or
//! magnitude is used instead); hostile inputs (oversized
//! slices, non-finite floats, overflow-sized counts,
//! integer arguments near the `i64` extremes — range
//! checks before any cast, so `i64::MIN` is refused, never
//! wrapped) are refused or capped instead of panicking,
//! and every solver loop and list result is bounded.
//! Honest limits: hydraulics uses the standard
//! one-dimensional textbook models (fully developed pipe
//! flow, quasi-steady draining, the elastic water-hammer
//! wave speed without pipe-constraint factors); kinetics
//! assumes well-mixed elementary steps and the
//! Michaelis-Menten steady state; SIR/SEIR results are the
//! deterministic mean-field ODEs, not agent-based forecasts,
//! and the final-size relation assumes a closed population
//! with homogeneous mixing; gravitational-wave inspiral is
//! the leading-order (Newtonian chirp) circular-orbit
//! formula, Hawking figures use the greybody-free textbook
//! constants, and Jeans/Bondi figures carry the usual
//! order-unity convention choices stated on each function;
//! seismic speeds, Omori parameters, and Gutenberg-Richter
//! `a`/`b` values are the caller's regional values, and
//! ocean-wave results are linear (Airy) theory.

/// Gravitational constant, m^3 kg^-1 s^-2 (CODATA 2018).
pub const GRAVITATIONAL_CONSTANT23: f64 = 6.674_30e-11;
/// Speed of light in vacuum, m/s (exact, SI).
pub const SPEED_OF_LIGHT23: f64 = 299_792_458.0;
/// Reduced Planck constant, J s (exact via SI definitions).
pub const HBAR23: f64 = 1.054_571_817e-34;
/// Boltzmann constant, J/K (exact, SI).
pub const BOLTZMANN23: f64 = 1.380_649e-23;
/// Gas constant, J/(mol K) (exact via SI definitions).
pub const GAS_CONSTANT23: f64 = 8.314_462_618_153_24;
/// Elementary charge, C (exact, SI).
pub const ELEMENTARY_CHARGE23: f64 = 1.602_176_634e-19;
/// Vacuum permittivity, F/m (CODATA 2018).
pub const VACUUM_PERMITTIVITY23: f64 = 8.854_187_812_8e-12;
/// Vacuum permeability, H/m (CODATA 2018).
pub const VACUUM_PERMEABILITY23: f64 = 1.256_637_062_12e-6;
/// Electron mass, kg (CODATA 2018).
pub const ELECTRON_MASS23: f64 = 9.109_383_701_5e-31;
/// Proton mass, kg (CODATA 2018).
pub const PROTON_MASS23: f64 = 1.672_621_923_69e-27;
/// Thomson cross-section, m^2 (CODATA 2018).
pub const THOMSON_CROSS_SECTION23: f64 = 6.652_458_732_1e-29;
/// Solar mass, kg (IAU nominal conversion).
pub const SOLAR_MASS23: f64 = 1.988_47e30;
/// Standard gravity, m/s^2 (exact conventional value).
pub const STANDARD_GRAVITY23: f64 = 9.806_65;
/// Earth rotation rate, rad/s (sidereal).
pub const EARTH_ROTATION_RAD_S23: f64 = 7.292_115_9e-5;
/// Earth mean radius, m.
pub const EARTH_RADIUS23: f64 = 6.371_0e6;
/// Seconds in a Julian year (365.25 days).
pub const JULIAN_YEAR_SECS23: f64 = 365.25 * 86_400.0;
/// Largest slice (samples, cohorts, points) considered.
pub const MAX_ITEMS23: usize = 10_000;
/// Most ODE integration steps in one epidemic simulation.
pub const MAX_SIM_STEPS23: i64 = 200_000;

fn finite_in23(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

fn positive23(value: f64, hi: f64) -> bool {
    finite_in23(value, f64::MIN_POSITIVE, hi)
}

fn nonnegative23(value: f64, hi: f64) -> bool {
    finite_in23(value, 0.0, hi)
}

fn fraction23(value: f64) -> bool {
    finite_in23(value, 0.0, 1.0)
}

fn ok23(value: f64) -> Option<f64> {
    if value.is_finite() {
        Some(value)
    } else {
        None
    }
}

/// Product of `numerators` over product of `denominators`,
/// computed on mantissas with a summed binary exponent so
/// intermediates neither underflow to a false 0 nor
/// overflow to a false inf/None when the true quotient is
/// representable (proof 25). `exp_offset` adds a further
/// power of two (for exp(-y) factors decomposed by the
/// caller). A zero numerator yields 0; a zero denominator
/// yields infinity, matching plain division.
fn scaled_prod_div23(numerators: &[f64], denominators: &[f64]) -> f64 {
    scaled_prod_div_exp23(numerators, denominators, 0)
}

#[allow(dead_code)]
/// (mantissa in [1, 2), exponent) for finite nonzero.
fn decompose23(value: f64) -> (f64, i32) {
    let mut value = value;
    let mut adjust = 0i32;
    if value.abs() < f64::MIN_POSITIVE {
        value *= 1.844_674_407_370_955_2e19; // 2^64, exact
        adjust = -64;
    }
    let bits = value.abs().to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i32 - 1023 + adjust;
    let mantissa = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52));
    (mantissa, exponent)
}

fn scaled_prod_div_exp23(numerators: &[f64], denominators: &[f64], exp_offset: i32) -> f64 {
    fn decompose(value: f64) -> (f64, i32) {
        decompose23(value)
    }
    let mut sign = 1.0f64;
    let mut mantissa = 1.0f64;
    let mut exponent = exp_offset;
    for &value in numerators {
        if value == 0.0 {
            return 0.0;
        }
        if !value.is_finite() {
            return value;
        }
        sign *= value.signum();
        let (m, e) = decompose(value);
        mantissa *= m;
        exponent += e;
        if mantissa >= 2.0 {
            mantissa /= 2.0;
            exponent += 1;
        }
    }
    for &value in denominators {
        if value == 0.0 {
            return sign * f64::INFINITY;
        }
        if !value.is_finite() {
            return 0.0;
        }
        sign *= value.signum();
        let (m, e) = decompose(value);
        mantissa /= m;
        exponent -= e;
        if mantissa < 1.0 {
            mantissa *= 2.0;
            exponent -= 1;
        }
    }
    // Split the power of two so subnormal results round
    // correctly instead of flushing through powi's 0.
    sign * mantissa * 2f64.powi(exponent / 2) * 2f64.powi(exponent - exponent / 2)
}

/// `exp(-y)` decomposed as `(mantissa, exponent)` with
/// value `mantissa * 2^exponent`, for `y >= 0`: the plain
/// exponential underflows to 0 past y ~ 745 although a
/// large prefactor can bring the product back into range.
#[allow(dead_code)]
fn exp_neg_parts23(y: f64) -> (f64, i32) {
    exp_parts23(-y)
}

/// `exp(y)` decomposed as `(mantissa, exponent)` with
/// value `mantissa * 2^exponent`: the plain exponential
/// underflows to 0 below y ~ -745 and overflows above
/// y ~ 710 although a prefactor can bring the product
/// back into range either way (proof 30).
fn exp_parts23(y: f64) -> (f64, i32) {
    if y == 0.0 {
        return (1.0, 0);
    }
    if y < -1.0e6 {
        // Decay beyond any prefactor's range: exactly 0
        // after scaling, never NaN from an infinite y.
        return (1.0, -2_000_000);
    }
    if y > 1.0e6 {
        // Growth beyond any prefactor's range: infinity
        // after scaling (a zero prefactor still yields 0
        // through the scaled product's zero numerator).
        return (1.0, 2_000_000);
    }
    exp_parts_dd23((y, 0.0))
}

/// Product of `numerators` over product of
/// `denominators`, times `exp(y)`, computed scaled so
/// the exponential factor itself never under/overflows
/// although the whole product is representable
/// (proof 30).
#[allow(dead_code)]
fn scaled_exp23(numerators: &[f64], denominators: &[f64], y: f64) -> f64 {
    let (mantissa, exponent) = exp_parts23(y);
    let mut nums: Vec<f64> = numerators.to_vec();
    nums.push(mantissa);
    scaled_prod_div_exp23(&nums, denominators, exponent)
}

/// `ln(a / b)` for positive, capped `a`/`b`, without
/// forming the ratio: `a / b` can overflow to infinity
/// (or underflow to zero) while the log ratio is a tame
/// few hundred, and when `a` is near `b` the difference
/// form through `ln_1p` keeps the small log ratio that
/// `ln(a) - ln(b)` would cancel away. Callers cap both
/// arguments far below `f64::MAX / 2`, so `2.0 * b` and
/// the Sterbenz-exact `a - b` in the near branch are safe.
fn log_ratio23(a: f64, b: f64) -> f64 {
    if a >= 0.5 * b && a <= 2.0 * b {
        ((a - b) / b).ln_1p()
    } else {
        a.ln() - b.ln()
    }
}

/// `base^q` for positive `base` as `(mantissa, exponent)`
/// with value `mantissa * 2^exponent`: the formed power
/// under/overflows although a prefactor can restore
/// range, and `q * ln(base)` rounds on a grid coarser
/// than the result when `|ln(base)|` is large. The
/// mantissa power and the exact product `q * exponent`
/// (split by `fma`) keep both parts accurate (proof 31).
fn scaled_pow23(base: f64, q: f64) -> (f64, i32) {
    let (mantissa, exponent) = decompose23(base);
    let product = q * exponent as f64;
    let residual = q.mul_add(exponent as f64, -product);
    let mut offset = product.floor();
    let mut fraction = product - offset + residual;
    if fraction < 0.0 {
        fraction += 1.0;
        offset -= 1.0;
    } else if fraction >= 1.0 {
        fraction -= 1.0;
        offset += 1.0;
    }
    (mantissa.powf(q) * fraction.exp2(), offset as i32)
}

/// Double-double arithmetic (hi + lo, about 106 bits)
/// for the two places where an f64 intermediate's own
/// rounding is the error: a difference of squares that
/// cancels (bulk modulus) and a remaining fraction
/// `1 - elapsed/lifetime` near 1 (Hawking mass-after),
/// where the lifetime coefficient itself must be known
/// far past f64 precision (proof 31).
fn two_prod23(a: f64, b: f64) -> (f64, f64) {
    let product = a * b;
    (product, a.mul_add(b, -product))
}

fn two_sum23(a: f64, b: f64) -> (f64, f64) {
    let sum = a + b;
    let bb = sum - a;
    (sum, (a - (sum - bb)) + (b - bb))
}

fn dd_norm23(hi: f64, lo: f64) -> (f64, f64) {
    two_sum23(hi, lo)
}

fn dd_mul23(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
    let (product, residual) = two_prod23(a.0, b.0);
    dd_norm23(product, residual + (a.0 * b.1 + a.1 * b.0))
}

fn dd_div23(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
    let q1 = a.0 / b.0;
    let (product, residual) = two_prod23(q1, b.0);
    let remainder = (a.0 - product) + (a.1 - residual - q1 * b.1);
    dd_norm23(q1, remainder / b.0)
}

/// Double-double log/exp machinery (proof 33): the
/// remaining log-domain composites formed their exponent
/// as an f64 sum of logs of magnitude up to about 744
/// cancelling to a tame result, so the exponent's own
/// grid (spacing about 1.1e-13 there) bounded the result
/// near 1e-13 relative. Carrying the exponent, and the
/// logs that form it, in double-double removes that
/// floor; the same applies to exponent products and
/// quotients formed in f64 at magnitude about 700.
const LN_2_DD23: (f64, f64) = (std::f64::consts::LN_2, 2.319_046_813_846_299_6e-17);
const LN_10_DD23: (f64, f64) = (std::f64::consts::LN_10, -2.170_756_223_382_249_5e-16);

fn dd_add23(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
    let (sum, residual) = two_sum23(a.0, b.0);
    dd_norm23(sum, residual + (a.1 + b.1))
}

fn dd_sub23(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
    dd_add23(a, (-b.0, -b.1))
}

fn dd_neg23(a: (f64, f64)) -> (f64, f64) {
    (-a.0, -a.1)
}

/// Sign of a normalized double-double (the hi part
/// dominates unless it is exactly zero).
fn dd_positive23(a: (f64, f64)) -> bool {
    a.0 > 0.0 || (a.0 == 0.0 && a.1 > 0.0)
}

fn dd_scale_pow2_23(a: (f64, f64), exponent: i32) -> (f64, f64) {
    // Split the power of two so subnormal results round
    // through the same path as scaled_prod_div_exp23.
    let hi = a.0 * 2f64.powi(exponent / 2) * 2f64.powi(exponent - exponent / 2);
    let lo = a.1 * 2f64.powi(exponent / 2) * 2f64.powi(exponent - exponent / 2);
    dd_norm23(hi, lo)
}

/// Product of `numerators` over product of
/// `denominators` as a double-double, computed on
/// mantissas with a summed binary exponent so the
/// quotient itself neither under/overflows nor rounds
/// at f64 precision when it is an exponent of magnitude
/// about 700 (proof 33). A zero numerator yields 0; a
/// zero denominator yields infinity, matching division.
fn dd_prod_div23(numerators: &[f64], denominators: &[f64]) -> (f64, f64) {
    let mut sign = 1.0f64;
    let mut mantissa = (1.0f64, 0.0f64);
    let mut exponent = 0i32;
    for &value in numerators {
        if value == 0.0 {
            return (0.0, 0.0);
        }
        sign *= value.signum();
        let (m, e) = decompose23(value);
        mantissa = dd_mul23(mantissa, (m, 0.0));
        exponent += e;
    }
    for &value in denominators {
        if value == 0.0 {
            return (sign * f64::INFINITY, 0.0);
        }
        sign *= value.signum();
        let (m, e) = decompose23(value);
        mantissa = dd_div23(mantissa, (m, 0.0));
        exponent -= e;
    }
    dd_scale_pow2_23((sign * mantissa.0, sign * mantissa.1), exponent)
}

/// `ln(x)` in double-double for positive finite `x`:
/// range-reduce the mantissa to [sqrt(1/2), sqrt(2)] and
/// sum the atanh series, so a log of magnitude about 744
/// is known far past its f64 grid (proof 33).
fn ln_dd23(x: f64) -> (f64, f64) {
    let (mut mantissa, mut exponent) = decompose23(x);
    if mantissa > std::f64::consts::SQRT_2 {
        mantissa /= 2.0;
        exponent += 1;
    }
    // m - 1 is Sterbenz-exact on [1/2, 2]; m + 1 is
    // carried as its exact two-sum.
    let z = dd_div23((mantissa - 1.0, 0.0), two_sum23(mantissa, 1.0));
    let z2 = dd_mul23(z, z);
    let mut sum = z;
    let mut term = z;
    for k in 1..=12 {
        term = dd_mul23(term, z2);
        sum = dd_add23(sum, dd_div23(term, ((2 * k + 1) as f64, 0.0)));
    }
    dd_add23(
        dd_mul23(LN_2_DD23, (exponent as f64, 0.0)),
        (2.0 * sum.0, 2.0 * sum.1),
    )
}

/// `ln(1 + z)` in double-double for `-1/2 <= z <= 1`,
/// through `2 atanh(z / (2 + z))` (proof 33).
fn ln1p_dd23(z: (f64, f64)) -> (f64, f64) {
    let w = dd_div23(z, dd_add23((2.0, 0.0), z));
    let w2 = dd_mul23(w, w);
    let mut sum = w;
    let mut term = w;
    for k in 1..=24 {
        term = dd_mul23(term, w2);
        sum = dd_add23(sum, dd_div23(term, ((2 * k + 1) as f64, 0.0)));
    }
    (2.0 * sum.0, 2.0 * sum.1)
}

/// `ln(a / b)` in double-double, as log_ratio23 but
/// without the f64 grid floor when the logs are large
/// and cancel against a later term (proof 33).
fn log_ratio_dd23(a: f64, b: f64) -> (f64, f64) {
    if a >= 0.5 * b && a <= 2.0 * b {
        ln1p_dd23(dd_div23((a - b, 0.0), (b, 0.0)))
    } else {
        dd_sub23(ln_dd23(a), ln_dd23(b))
    }
}

/// `-ln(1 - z) / z - 1 = z/2 + z^2/3 + ...` in
/// double-double for `0 <= z <= 1/2`, by Horner: the
/// SIR final-size and branching-extinction residuals
/// cancel against their formed sides near the critical
/// root, where this series is the residual's sign
/// (proof 34).
fn neg_ln1m_series_dd23(z: f64) -> (f64, f64) {
    let mut acc = (0.0_f64, 0.0_f64);
    for k in (2..=81).rev() {
        acc = dd_add23(
            dd_div23((1.0, 0.0), (k as f64, 0.0)),
            dd_mul23((z, 0.0), acc),
        );
    }
    dd_mul23((z, 0.0), acc)
}

/// `log10(x)` in double-double (proof 33).
fn log10_dd23(x: f64) -> (f64, f64) {
    dd_div23(ln_dd23(x), LN_10_DD23)
}

/// `exp(y)` decomposed as `(mantissa, exponent)` for a
/// double-double `y`: the remainder `y - exponent ln 2`
/// is formed in double-double, so the mantissa is not
/// bounded by the f64 grid of `y / ln 2` at large `|y|`
/// (proof 33; exp_parts23 routes through here too).
fn exp_parts_dd23(y: (f64, f64)) -> (f64, i32) {
    if y.0 == 0.0 && y.1 == 0.0 {
        return (1.0, 0);
    }
    if y.0 < -1.0e6 {
        return (1.0, -2_000_000);
    }
    if y.0 > 1.0e6 {
        return (1.0, 2_000_000);
    }
    let exponent = (y.0 / std::f64::consts::LN_2).floor();
    let remainder = dd_sub23(y, dd_mul23(LN_2_DD23, (exponent, 0.0)));
    (
        remainder.0.exp() * (1.0 + remainder.1.exp_m1()),
        exponent as i32,
    )
}

/// `exp(y)` for a double-double `y` (proof 33).
fn exp_dd23(y: (f64, f64)) -> f64 {
    let (mantissa, exponent) = exp_parts_dd23(y);
    scaled_prod_div_exp23(&[mantissa], &[], exponent)
}

/// `exp(y) - 1` for a double-double `y`: the expm1 form
/// near zero, where `exp_dd23(y) - 1` would round onto
/// the grid at 1, and the plain difference elsewhere
/// (proof 34).
fn expm1_dd23(y: (f64, f64)) -> f64 {
    if y.0.abs() < 0.5 {
        y.0.exp_m1() + y.0.exp() * y.1
    } else {
        exp_dd23(y) - 1.0
    }
}

/// Product of `numerators` over product of
/// `denominators`, times `exp(y)` for a double-double
/// `y`, computed scaled as in scaled_exp23 (proof 33).
fn scaled_exp_dd23(numerators: &[f64], denominators: &[f64], y: (f64, f64)) -> f64 {
    let (mantissa, exponent) = exp_parts_dd23(y);
    let mut nums: Vec<f64> = numerators.to_vec();
    nums.push(mantissa);
    scaled_prod_div_exp23(&nums, denominators, exponent)
}

/// A bounded integer argument, checked before any cast so
/// `i64::MIN` and other extremes are refused, not wrapped.
fn count_in23(value: i64, lo: i64, hi: i64) -> Option<i64> {
    if value >= lo && value <= hi {
        Some(value)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Fluid and hydraulic timing.
// ---------------------------------------------------------------------

/// Pipe-flow regime from the Reynolds number, using the
/// conventional 2300 / 4000 transition band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowRegime23 {
    Laminar,
    Transitional,
    Turbulent,
}

/// Reynolds number `rho v D / mu`.
pub fn reynolds_number23(
    velocity_m_s: f64,
    diameter_m: f64,
    density_kg_m3: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6)
        || !positive23(diameter_m, 1.0e6)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
    {
        return None;
    }
    // Scaled: rho v landed deep subnormal although
    // D / mu restores range (proof 29).
    ok23(scaled_prod_div23(
        &[density_kg_m3, velocity_m_s, diameter_m],
        &[dynamic_viscosity_pa_s],
    ))
}

/// Reynolds number from kinematic viscosity: `v D / nu`.
pub fn reynolds_kinematic23(
    velocity_m_s: f64,
    diameter_m: f64,
    kinematic_viscosity_m2_s: f64,
) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6)
        || !positive23(diameter_m, 1.0e6)
        || !positive23(kinematic_viscosity_m2_s, 1.0e3)
    {
        return None;
    }
    // Scaled: v D landed deep subnormal although
    // 1/nu restores range (proof 29).
    ok23(scaled_prod_div23(
        &[velocity_m_s, diameter_m],
        &[kinematic_viscosity_m2_s],
    ))
}

/// Flow regime for a Reynolds number (2300 / 4000 band).
pub fn flow_regime23(reynolds: f64) -> Option<FlowRegime23> {
    if !nonnegative23(reynolds, 1.0e15) {
        return None;
    }
    Some(if reynolds < 2_300.0 {
        FlowRegime23::Laminar
    } else if reynolds <= 4_000.0 {
        FlowRegime23::Transitional
    } else {
        FlowRegime23::Turbulent
    })
}

/// Cross-sectional area of a circular pipe, m^2.
pub fn pipe_area23(diameter_m: f64) -> Option<f64> {
    if !positive23(diameter_m, 1.0e6) {
        return None;
    }
    ok23(std::f64::consts::PI * diameter_m * diameter_m / 4.0)
}

/// Mean velocity from volumetric flow in a circular pipe.
pub fn mean_velocity_from_flow23(flow_m3_s: f64, diameter_m: f64) -> Option<f64> {
    if !nonnegative23(flow_m3_s, 1.0e12) || !positive23(diameter_m, 1.0e6) {
        return None;
    }
    // Scaled: sequential division still passed a
    // subnormal flow through the subnormal grid at
    // 4 Q / pi before the diameter factors restored
    // range (proof 28).
    ok23(scaled_prod_div23(
        &[4.0, flow_m3_s],
        &[std::f64::consts::PI, diameter_m, diameter_m],
    ))
}

/// Volumetric flow from mean velocity in a circular pipe.
pub fn flow_from_velocity23(velocity_m_s: f64, diameter_m: f64) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6) || !positive23(diameter_m, 1.0e6) {
        return None;
    }
    // Scaled: pi/4 * v landed subnormal for subnormal
    // v although d^2 restores range (proof 28).
    ok23(scaled_prod_div23(
        &[std::f64::consts::PI, velocity_m_s, diameter_m, diameter_m],
        &[4.0],
    ))
}

/// Hydraulic diameter of a rectangular duct, `2ab/(a+b)`.
pub fn hydraulic_diameter_rect23(width_m: f64, height_m: f64) -> Option<f64> {
    if !positive23(width_m, 1.0e6) || !positive23(height_m, 1.0e6) {
        return None;
    }
    // Scaled harmonic form: 2ab underflows for tiny ducts.
    let (small, large) = (width_m.min(height_m), width_m.max(height_m));
    ok23(2.0 * small / (1.0 + small / large))
}

/// Plug-flow transit time through a pipe of given length
/// at the given volumetric flow, seconds.
pub fn pipe_transit_time23(length_m: f64, flow_m3_s: f64, diameter_m: f64) -> Option<f64> {
    if !nonnegative23(length_m, 1.0e9) {
        return None;
    }
    if !nonnegative23(flow_m3_s, 1.0e12) || !positive23(diameter_m, 1.0e6) || flow_m3_s == 0.0 {
        return None;
    }
    // Scaled directly, not via the mean velocity: that
    // underflowed to a false zero (and refusal) although
    // L pi D^2 / (4 Q) is representable (proof 29).
    ok23(scaled_prod_div23(
        &[length_m, std::f64::consts::PI, diameter_m, diameter_m],
        &[4.0, flow_m3_s],
    ))
}

/// Mean residence time of a vessel, `V / Q`, seconds.
pub fn residence_time23(volume_m3: f64, flow_m3_s: f64) -> Option<f64> {
    if !nonnegative23(volume_m3, 1.0e15) || !positive23(flow_m3_s, 1.0e12) {
        return None;
    }
    ok23(volume_m3 / flow_m3_s)
}

/// Well-mixed tank washout: time for a tracer concentration
/// to fall to `fraction` of its start under clean inflow,
/// `-(V/Q) ln(fraction)`, seconds.
pub fn washout_time23(volume_m3: f64, flow_m3_s: f64, fraction: f64) -> Option<f64> {
    if !nonnegative23(volume_m3, 1.0e15)
        || !positive23(flow_m3_s, 1.0e12)
        || !positive23(fraction, 1.0)
    {
        return None;
    }
    // Scaled directly, not via residence time: V/Q can
    // overflow although -ln(fraction) restores the
    // washout (proof 28).
    ok23(scaled_prod_div23(
        &[volume_m3, -fraction.ln()],
        &[flow_m3_s],
    ))
}

/// Torricelli efflux velocity under a head, `sqrt(2 g h)`.
pub fn torricelli_velocity23(head_m: f64) -> Option<f64> {
    if !nonnegative23(head_m, 1.0e6) {
        return None;
    }
    // sqrt of sides: 2 g h landed subnormal although
    // its root is normal (proof 28).
    ok23((2.0 * STANDARD_GRAVITY23).sqrt() * head_m.sqrt())
}

/// Orifice flow `Cd A sqrt(2 g h)`, m^3/s.
pub fn orifice_flow23(discharge_coeff: f64, orifice_area_m2: f64, head_m: f64) -> Option<f64> {
    if !positive23(discharge_coeff, 1.0) || !positive23(orifice_area_m2, 1.0e9) {
        return None;
    }
    ok23(scaled_prod_div23(
        &[
            discharge_coeff,
            orifice_area_m2,
            torricelli_velocity23(head_m)?,
        ],
        &[],
    ))
}

/// Time for a prismatic tank (cross-section `tank_area_m2`)
/// to drain through an orifice from head `h0_m` down to
/// `h1_m`: `2 A (sqrt(h0)-sqrt(h1)) / (Cd a sqrt(2g))`.
pub fn tank_drain_time23(
    tank_area_m2: f64,
    orifice_area_m2: f64,
    discharge_coeff: f64,
    h0_m: f64,
    h1_m: f64,
) -> Option<f64> {
    if !positive23(tank_area_m2, 1.0e12)
        || !positive23(orifice_area_m2, 1.0e12)
        || !positive23(discharge_coeff, 1.0)
        || !nonnegative23(h0_m, 1.0e6)
        || !nonnegative23(h1_m, h0_m)
    {
        return None;
    }
    if h0_m == h1_m {
        return Some(0.0);
    }
    // sqrt(h0)-sqrt(h1) factored as
    // (h0-h1)/(sqrt(h0)+sqrt(h1)): the direct difference
    // cancels for close heads. Sequential division keeps
    // the denominator product from underflowing.
    // Scaled: the numerator underflowed although the
    // equally tiny denominator restores it (proof 28).
    ok23(scaled_prod_div23(
        &[2.0, tank_area_m2, h0_m - h1_m],
        &[
            h0_m.sqrt() + h1_m.sqrt(),
            discharge_coeff,
            orifice_area_m2,
            (2.0 * STANDARD_GRAVITY23).sqrt(),
        ],
    ))
}

/// Head remaining after draining a prismatic tank for
/// `elapsed_secs` (zero once empty), the inverse of
/// [`tank_drain_time23`].
pub fn tank_head_after23(
    tank_area_m2: f64,
    orifice_area_m2: f64,
    discharge_coeff: f64,
    h0_m: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !positive23(tank_area_m2, 1.0e12)
        || !positive23(orifice_area_m2, 1.0e12)
        || !positive23(discharge_coeff, 1.0)
        || !nonnegative23(h0_m, 1.0e6)
        || !nonnegative23(elapsed_secs, 1.0e12)
    {
        return None;
    }
    // Scaled: Cd * a underflowed to a false zero drop
    // although t / A restores it (proof 28).
    let drop = scaled_prod_div23(
        &[
            discharge_coeff,
            orifice_area_m2,
            (2.0 * STANDARD_GRAVITY23).sqrt(),
            elapsed_secs,
        ],
        &[2.0, tank_area_m2],
    );
    let root = (h0_m.sqrt() - drop).max(0.0);
    ok23(root * root)
}

/// Time to fill (or empty) a volume at constant inflow and
/// outflow; refuses when the net rate has the wrong sign
/// for the requested direction (`fill` true needs net > 0).
pub fn fill_time23(volume_m3: f64, inflow_m3_s: f64, outflow_m3_s: f64, fill: bool) -> Option<f64> {
    if !nonnegative23(volume_m3, 1.0e15)
        || !nonnegative23(inflow_m3_s, 1.0e12)
        || !nonnegative23(outflow_m3_s, 1.0e12)
    {
        return None;
    }
    let net = if fill {
        inflow_m3_s - outflow_m3_s
    } else {
        outflow_m3_s - inflow_m3_s
    };
    if net <= 0.0 {
        return None;
    }
    ok23(volume_m3 / net)
}

/// Hydraulic pump power `rho g Q H / eta`, watts.
pub fn pump_power23(
    density_kg_m3: f64,
    flow_m3_s: f64,
    head_m: f64,
    efficiency: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6)
        || !nonnegative23(flow_m3_s, 1.0e12)
        || !nonnegative23(head_m, 1.0e6)
        || !positive23(efficiency, 1.0)
    {
        return None;
    }
    // Scaled: rho g Q landed subnormal although
    // H / eta restores range (proof 28).
    ok23(scaled_prod_div23(
        &[density_kg_m3, STANDARD_GRAVITY23, flow_m3_s, head_m],
        &[efficiency],
    ))
}

/// Head a pump of given shaft power can sustain at a flow.
pub fn pump_head_from_power23(
    power_w: f64,
    density_kg_m3: f64,
    flow_m3_s: f64,
    efficiency: f64,
) -> Option<f64> {
    if !nonnegative23(power_w, 1.0e15)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(flow_m3_s, 1.0e12)
        || !positive23(efficiency, 1.0)
    {
        return None;
    }
    // Scaled: rho g Q underflowed to a false inf
    // denominator (proof 28).
    ok23(scaled_prod_div23(
        &[power_w, efficiency],
        &[density_kg_m3, STANDARD_GRAVITY23, flow_m3_s],
    ))
}

/// Velocity head `v^2 / (2g)`, metres.
pub fn velocity_head23(velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6) {
        return None;
    }
    ok23(velocity_m_s * velocity_m_s / (2.0 * STANDARD_GRAVITY23))
}

/// Dynamic (stagnation) pressure `rho v^2 / 2`, pascals.
pub fn dynamic_pressure23(density_kg_m3: f64, velocity_m_s: f64) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) || !nonnegative23(velocity_m_s, 1.0e6) {
        return None;
    }
    ok23(0.5 * density_kg_m3 * velocity_m_s * velocity_m_s)
}

/// Pitot velocity from a stagnation-minus-static pressure.
pub fn pitot_velocity23(delta_p_pa: f64, density_kg_m3: f64) -> Option<f64> {
    if !nonnegative23(delta_p_pa, 1.0e12) || !positive23(density_kg_m3, 1.0e6) {
        return None;
    }
    // sqrt of sides: 2 dp / rho over/underflowed
    // although its root is representable (proof 28).
    ok23((2.0 * delta_p_pa).sqrt() / density_kg_m3.sqrt())
}

/// Venturi flow from the throat pressure drop:
/// `Cd A2 sqrt(2 dp / (rho (1 - (A2/A1)^2)))`.
pub fn venturi_flow23(
    discharge_coeff: f64,
    inlet_area_m2: f64,
    throat_area_m2: f64,
    delta_p_pa: f64,
    density_kg_m3: f64,
) -> Option<f64> {
    if !positive23(discharge_coeff, 1.0)
        || !positive23(inlet_area_m2, 1.0e9)
        || !positive23(throat_area_m2, inlet_area_m2)
        || throat_area_m2 >= inlet_area_m2
        || !nonnegative23(delta_p_pa, 1.0e12)
        || !positive23(density_kg_m3, 1.0e6)
    {
        return None;
    }
    // Factored: 1 - (A2/A1)^2 cancels for a throat near
    // the inlet; writing it as (A1-A2)(A1+A2)/A1^2
    // leaves sqrt sides and a scaled product (proof 28).
    ok23(scaled_prod_div23(
        &[
            discharge_coeff,
            throat_area_m2,
            inlet_area_m2,
            (2.0 * delta_p_pa).sqrt(),
        ],
        &[
            density_kg_m3.sqrt(),
            (inlet_area_m2 - throat_area_m2).sqrt(),
            (inlet_area_m2 + throat_area_m2).sqrt(),
        ],
    ))
}

/// Darcy-Weisbach head loss `f (L/D) v^2/(2g)`, metres.
pub fn darcy_head_loss23(
    friction_factor: f64,
    length_m: f64,
    diameter_m: f64,
    velocity_m_s: f64,
) -> Option<f64> {
    if !nonnegative23(friction_factor, 10.0)
        || !nonnegative23(length_m, 1.0e9)
        || !positive23(diameter_m, 1.0e6)
    {
        return None;
    }
    velocity_head23(velocity_m_s)?;
    // Scaled with v^2 expanded: L/D overflowed and v^2
    // underflowed in the formed factors although the
    // loss is representable (proof 28).
    ok23(scaled_prod_div23(
        &[friction_factor, length_m, velocity_m_s, velocity_m_s],
        &[diameter_m, 2.0 * STANDARD_GRAVITY23],
    ))
}

/// Darcy-Weisbach pressure drop, pascals.
pub fn darcy_pressure_drop23(
    friction_factor: f64,
    length_m: f64,
    diameter_m: f64,
    velocity_m_s: f64,
    density_kg_m3: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6)
        || !nonnegative23(friction_factor, 10.0)
        || !nonnegative23(length_m, 1.0e9)
        || !positive23(diameter_m, 1.0e6)
        || !nonnegative23(velocity_m_s, 1.0e6)
    {
        return None;
    }
    // Scaled directly (g cancels), not via the head
    // loss: that can overflow although rho brings the
    // pressure drop back (proof 28).
    ok23(scaled_prod_div23(
        &[
            density_kg_m3,
            friction_factor,
            length_m,
            velocity_m_s,
            velocity_m_s,
        ],
        &[2.0, diameter_m],
    ))
}

/// Minor (fitting) head loss `K v^2/(2g)`, metres.
pub fn minor_loss23(loss_coeff: f64, velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(loss_coeff, 1.0e6) {
        return None;
    }
    velocity_head23(velocity_m_s)?;
    // Scaled with v^2 expanded: the formed velocity
    // head landed deep subnormal although K restores
    // it (proof 28).
    ok23(scaled_prod_div23(
        &[loss_coeff, velocity_m_s, velocity_m_s],
        &[2.0 * STANDARD_GRAVITY23],
    ))
}

/// Laminar Darcy friction factor `64 / Re`.
pub fn friction_factor_laminar23(reynolds: f64) -> Option<f64> {
    if !positive23(reynolds, 1.0e15) {
        return None;
    }
    ok23(64.0 / reynolds)
}

/// Haaland explicit approximation to the Colebrook friction
/// factor for relative roughness `roughness/diameter`.
pub fn friction_factor_haaland23(reynolds: f64, relative_roughness: f64) -> Option<f64> {
    if !positive23(reynolds, 1.0e15) || !nonnegative23(relative_roughness, 1.0) {
        return None;
    }
    // Haaland is a turbulent-flow correlation; below the
    // transition band it fabricates a factor (about 11.9
    // at Re = 10, where the laminar truth is 6.4, and an
    // exploding one near Re = 6.9 where its inner term
    // crosses 1). Refuse there, as Swamee-Jain and
    // Colebrook already do; use friction_factor_laminar23
    // / colebrook there (proof 32).
    if reynolds < 2_300.0 {
        return None;
    }
    let inner = (relative_roughness / 3.7).powf(1.11) + 6.9 / reynolds;
    if inner <= 0.0 {
        return None;
    }
    let inv_sqrt = -1.8 * inner.log10();
    if inv_sqrt <= 0.0 {
        return None;
    }
    ok23(1.0 / (inv_sqrt * inv_sqrt))
}

/// Swamee-Jain explicit friction factor (turbulent range).
/// Below the turbulent threshold the correlation fabricates
/// a factor (12.6 at Re = 10, where laminar truth is 6.4),
/// so laminar/transitional Reynolds numbers are refused;
/// use friction_factor_laminar23 / colebrook there.
pub fn friction_factor_swamee_jain23(reynolds: f64, relative_roughness: f64) -> Option<f64> {
    if !positive23(reynolds, 1.0e15)
        || reynolds < 4_000.0
        || !nonnegative23(relative_roughness, 1.0)
    {
        return None;
    }
    let denom = (relative_roughness / 3.7 + 5.74 / reynolds.powf(0.9)).log10();
    if denom == 0.0 {
        return None;
    }
    ok23(0.25 / (denom * denom))
}

/// Colebrook friction factor by bounded fixed-point
/// iteration seeded with the Haaland value.
pub fn friction_factor_colebrook23(reynolds: f64, relative_roughness: f64) -> Option<f64> {
    if !positive23(reynolds, 1.0e15) || !nonnegative23(relative_roughness, 1.0) {
        return None;
    }
    // Colebrook is a turbulent-flow correlation; below the
    // transition band the exact laminar factor is 64/Re.
    if reynolds < 2300.0 {
        return ok23(64.0 / reynolds);
    }
    let mut inv_sqrt = 1.0 / friction_factor_haaland23(reynolds, relative_roughness)?.sqrt();
    for _ in 0..100 {
        let arg = relative_roughness / 3.7 + 2.51 * inv_sqrt / reynolds;
        if arg <= 0.0 {
            return None;
        }
        let next = -2.0 * arg.log10();
        if next <= 0.0 || !next.is_finite() {
            return None;
        }
        // Relative tolerance: the absolute 1e-12 stop left
        // the factor about 6.6e-14 relative off the root
        // at the transition band edge (proof 34). The
        // iteration contracts by about 0.21 per step, so
        // 100 steps reach the f64 grid from the Haaland
        // start at every admitted input.
        if (next - inv_sqrt).abs() <= 4.0 * f64::EPSILON * inv_sqrt {
            inv_sqrt = next;
            break;
        }
        inv_sqrt = next;
    }
    ok23(1.0 / (inv_sqrt * inv_sqrt))
}

/// Hagen-Poiseuille laminar flow in a circular pipe:
/// `pi D^4 dp / (128 mu L)`, m^3/s.
pub fn hagen_poiseuille_flow23(
    diameter_m: f64,
    delta_p_pa: f64,
    dynamic_viscosity_pa_s: f64,
    length_m: f64,
) -> Option<f64> {
    if !positive23(diameter_m, 1.0e3)
        || !nonnegative23(delta_p_pa, 1.0e12)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || !positive23(length_m, 1.0e9)
    {
        return None;
    }
    // Scaled with D^4 expanded: D^4 and mu L both
    // underflowed to a 0/0 refusal (proof 28).
    ok23(scaled_prod_div23(
        &[
            std::f64::consts::PI,
            diameter_m,
            diameter_m,
            diameter_m,
            diameter_m,
            delta_p_pa,
        ],
        &[128.0, dynamic_viscosity_pa_s, length_m],
    ))
}

/// Hagen-Poiseuille pressure drop at a given flow, pascals.
pub fn hagen_poiseuille_pressure_drop23(
    diameter_m: f64,
    flow_m3_s: f64,
    dynamic_viscosity_pa_s: f64,
    length_m: f64,
) -> Option<f64> {
    if !positive23(diameter_m, 1.0e3)
        || !nonnegative23(flow_m3_s, 1.0e12)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || !positive23(length_m, 1.0e9)
    {
        return None;
    }
    ok23(scaled_prod_div23(
        &[128.0, dynamic_viscosity_pa_s, length_m, flow_m3_s],
        &[
            std::f64::consts::PI,
            diameter_m,
            diameter_m,
            diameter_m,
            diameter_m,
        ],
    ))
}

/// Wall shear stress in a pipe from the pressure gradient,
/// `dp D / (4 L)`, pascals.
pub fn pipe_wall_shear23(delta_p_pa: f64, diameter_m: f64, length_m: f64) -> Option<f64> {
    if !nonnegative23(delta_p_pa, 1.0e12)
        || !positive23(diameter_m, 1.0e6)
        || !positive23(length_m, 1.0e9)
    {
        return None;
    }
    // Scaled: dp D landed subnormal although 4 L
    // restores range (proof 28).
    ok23(scaled_prod_div23(
        &[delta_p_pa, diameter_m],
        &[4.0, length_m],
    ))
}

/// Laminar entrance length, about `0.05 Re D`, metres.
pub fn entrance_length_laminar23(reynolds: f64, diameter_m: f64) -> Option<f64> {
    if !nonnegative23(reynolds, 1.0e15) || !positive23(diameter_m, 1.0e6) {
        return None;
    }
    // Scaled: 0.05 Re landed subnormal although D
    // restores range (proof 29).
    ok23(scaled_prod_div23(&[0.05, reynolds, diameter_m], &[]))
}

/// Manning mean velocity `(1/n) R^(2/3) S^(1/2)`, m/s.
pub fn manning_velocity23(manning_n: f64, hydraulic_radius_m: f64, slope: f64) -> Option<f64> {
    if !positive23(manning_n, 10.0)
        || !positive23(hydraulic_radius_m, 1.0e6)
        || !nonnegative23(slope, 10.0)
    {
        return None;
    }
    // Scaled: R^(2/3) sqrt(S) landed deep subnormal
    // although 1/n restores range (proof 29).
    ok23(scaled_prod_div23(
        &[hydraulic_radius_m.powf(2.0 / 3.0), slope.sqrt()],
        &[manning_n],
    ))
}

/// Manning flow for a channel cross-section, m^3/s.
pub fn manning_flow23(
    manning_n: f64,
    area_m2: f64,
    hydraulic_radius_m: f64,
    slope: f64,
) -> Option<f64> {
    if !positive23(manning_n, 10.0)
        || !nonnegative23(area_m2, 1.0e12)
        || !positive23(hydraulic_radius_m, 1.0e6)
        || !nonnegative23(slope, 10.0)
    {
        return None;
    }
    // Scaled directly, not via the velocity: that can
    // overflow although a tiny area restores the flow
    // (proof 28).
    ok23(scaled_prod_div23(
        &[area_m2, hydraulic_radius_m.powf(2.0 / 3.0), slope.sqrt()],
        &[manning_n],
    ))
}

/// Hydraulic radius of a rectangular open channel of width
/// `b` flowing at depth `y`: `b y / (b + 2y)`.
pub fn hydraulic_radius_rect_channel23(width_m: f64, depth_m: f64) -> Option<f64> {
    if !positive23(width_m, 1.0e6) || !positive23(depth_m, 1.0e6) {
        return None;
    }
    // Scaled: b y underflowed although b + 2y is
    // equally tiny (proof 28).
    ok23(scaled_prod_div23(
        &[width_m, depth_m],
        &[width_m + 2.0 * depth_m],
    ))
}

/// Chezy velocity `C sqrt(R S)`, m/s.
pub fn chezy_velocity23(chezy_c: f64, hydraulic_radius_m: f64, slope: f64) -> Option<f64> {
    if !positive23(chezy_c, 1.0e4)
        || !positive23(hydraulic_radius_m, 1.0e6)
        || !nonnegative23(slope, 10.0)
    {
        return None;
    }
    // sqrt of sides: R S underflowed although its
    // root is representable (proof 28).
    ok23(scaled_prod_div23(
        &[chezy_c, hydraulic_radius_m.sqrt(), slope.sqrt()],
        &[],
    ))
}

/// Critical depth in a rectangular channel for discharge
/// per unit width `q`: `(q^2/g)^(1/3)`, metres.
pub fn critical_depth_rect23(flow_per_width_m2_s: f64) -> Option<f64> {
    if !nonnegative23(flow_per_width_m2_s, 1.0e9) {
        return None;
    }
    // (q^2/g)^(1/3) as (q/sqrt(g))^(2/3): q^2
    // underflowed although the depth is representable
    // (proof 28).
    ok23((flow_per_width_m2_s / STANDARD_GRAVITY23.sqrt()).powf(2.0 / 3.0))
}

/// Froude number `v / sqrt(g depth)` for open-channel flow.
pub fn froude_number23(velocity_m_s: f64, depth_m: f64) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6) || !positive23(depth_m, 1.0e6) {
        return None;
    }
    ok23(velocity_m_s / (STANDARD_GRAVITY23 * depth_m).sqrt())
}

/// Specific energy `y + v^2/(2g)` in an open channel, m.
pub fn specific_energy23(depth_m: f64, velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(depth_m, 1.0e6) {
        return None;
    }
    ok23(depth_m + velocity_head23(velocity_m_s)?)
}

/// Rectangular sharp-crested weir flow `Cw L H^1.5` with
/// the caller's weir coefficient (about 1.84 SI), m^3/s.
pub fn rect_weir_flow23(weir_coeff: f64, crest_length_m: f64, head_m: f64) -> Option<f64> {
    if !positive23(weir_coeff, 100.0)
        || !positive23(crest_length_m, 1.0e6)
        || !nonnegative23(head_m, 1.0e6)
    {
        return None;
    }
    // Scaled: Cw L landed subnormal although H^1.5
    // restores range (proof 28).
    ok23(scaled_prod_div23(
        &[weir_coeff, crest_length_m, head_m.powf(1.5)],
        &[],
    ))
}

/// V-notch weir flow
/// `(8/15) Cd sqrt(2g) tan(theta/2) H^2.5`, m^3/s.
pub fn v_notch_weir_flow23(discharge_coeff: f64, notch_angle_deg: f64, head_m: f64) -> Option<f64> {
    if !positive23(discharge_coeff, 1.0)
        || !positive23(notch_angle_deg, 179.0)
        || !nonnegative23(head_m, 1.0e6)
    {
        return None;
    }
    // Scaled: for a tiny notch angle tan(theta/2) itself
    // landed on the subnormal grid and the formed
    // product went deeper, although H^2.5 restores
    // range; below 1e-6 degrees tan(theta/2) equals
    // theta pi / 360 to far below f64 precision, so
    // that form rides as scaled factors (proof 29).
    if notch_angle_deg < 1.0e-6 {
        return ok23(scaled_prod_div23(
            &[
                8.0,
                discharge_coeff,
                (2.0 * STANDARD_GRAVITY23).sqrt(),
                notch_angle_deg,
                std::f64::consts::PI,
                head_m.powf(2.5),
            ],
            &[15.0, 360.0],
        ));
    }
    let half = (notch_angle_deg.to_radians() / 2.0).tan();
    ok23(scaled_prod_div23(
        &[
            8.0,
            discharge_coeff,
            (2.0 * STANDARD_GRAVITY23).sqrt(),
            half,
            head_m.powf(2.5),
        ],
        &[15.0],
    ))
}

/// Elastic water-hammer wave speed in a thin-walled pipe:
/// `sqrt(K/rho) / sqrt(1 + K D/(E t))`, m/s, with fluid
/// bulk modulus `K`, pipe modulus `E`, wall thickness `t`.
pub fn water_hammer_wave_speed23(
    bulk_modulus_pa: f64,
    density_kg_m3: f64,
    diameter_m: f64,
    pipe_modulus_pa: f64,
    wall_thickness_m: f64,
) -> Option<f64> {
    if !positive23(bulk_modulus_pa, 1.0e13)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(diameter_m, 1.0e6)
        || !positive23(pipe_modulus_pa, 1.0e14)
        || !positive23(wall_thickness_m, 1.0e6)
    {
        return None;
    }
    // 1/a^2 = rho/K + rho D/(E t). Forming the flex term
    // K D/(E t) overflows (and E t underflows) for extreme
    // flexibility although a itself is representable; the
    // hypot of the two root terms does not.
    let rigid_term = density_kg_m3.sqrt() / bulk_modulus_pa.sqrt();
    let flex_term =
        density_kg_m3.sqrt() / pipe_modulus_pa.sqrt() * diameter_m.sqrt() / wall_thickness_m.sqrt();
    if !flex_term.is_finite() {
        // Flexibility dominates utterly; a is the reciprocal
        // product, which stays representable.
        return ok23(
            pipe_modulus_pa.sqrt() * wall_thickness_m.sqrt()
                / density_kg_m3.sqrt()
                / diameter_m.sqrt(),
        );
    }
    ok23(1.0 / rigid_term.hypot(flex_term))
}

/// Joukowsky pressure surge `rho a delta_v`, pascals.
pub fn joukowsky_pressure_rise23(
    density_kg_m3: f64,
    wave_speed_m_s: f64,
    velocity_change_m_s: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6)
        || !positive23(wave_speed_m_s, 1.0e7)
        || !nonnegative23(velocity_change_m_s, 1.0e6)
    {
        return None;
    }
    // Scaled: rho a landed subnormal although delta_v
    // restores range (proof 29).
    ok23(scaled_prod_div23(
        &[density_kg_m3, wave_speed_m_s, velocity_change_m_s],
        &[],
    ))
}

/// Joukowsky head surge `a delta_v / g`, metres.
pub fn joukowsky_head_rise23(wave_speed_m_s: f64, velocity_change_m_s: f64) -> Option<f64> {
    if !positive23(wave_speed_m_s, 1.0e7) || !nonnegative23(velocity_change_m_s, 1.0e6) {
        return None;
    }
    ok23(wave_speed_m_s * velocity_change_m_s / STANDARD_GRAVITY23)
}

/// Pipe period `2L/a`: a valve closing faster than this
/// sees the full Joukowsky surge, seconds.
pub fn pipe_period23(length_m: f64, wave_speed_m_s: f64) -> Option<f64> {
    if !nonnegative23(length_m, 1.0e9) || !positive23(wave_speed_m_s, 1.0e7) {
        return None;
    }
    ok23(2.0 * length_m / wave_speed_m_s)
}

/// Whether a valve closure counts as rapid (full surge):
/// closure time at or below the pipe period.
pub fn valve_closure_is_rapid23(
    closure_secs: f64,
    length_m: f64,
    wave_speed_m_s: f64,
) -> Option<bool> {
    if !nonnegative23(closure_secs, 1.0e9) {
        return None;
    }
    Some(closure_secs <= pipe_period23(length_m, wave_speed_m_s)?)
}

/// Vortex-shedding frequency `St v / D`, Hz (St ~ 0.2 for
/// a circular cylinder in the subcritical range).
pub fn vortex_shedding_freq23(strouhal: f64, velocity_m_s: f64, diameter_m: f64) -> Option<f64> {
    if !positive23(strouhal, 10.0)
        || !nonnegative23(velocity_m_s, 1.0e6)
        || !positive23(diameter_m, 1.0e6)
    {
        return None;
    }
    // Scaled: St * v lands deep subnormal although
    // dividing by a tiny diameter restores range
    // (proof 32).
    ok23(scaled_prod_div23(&[strouhal, velocity_m_s], &[diameter_m]))
}

/// Capillary rise `2 sigma cos(theta) / (rho g r)`, m;
/// negative for a non-wetting contact angle above 90 deg.
pub fn capillary_rise23(
    surface_tension_n_m: f64,
    contact_angle_deg: f64,
    density_kg_m3: f64,
    tube_radius_m: f64,
) -> Option<f64> {
    if !nonnegative23(surface_tension_n_m, 100.0)
        || !finite_in23(contact_angle_deg, 0.0, 180.0)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(tube_radius_m, 1.0e6)
    {
        return None;
    }
    // Near 90 degrees cos is sin of the small
    // co-angle: the formed radian argument rounds on a
    // grid far coarser than the cosine itself, and at
    // exactly 90 degrees it read about 6.1e-17 instead
    // of zero (proof 32, as beta_parameter23 in
    // proof 30).
    let cos_theta = if contact_angle_deg >= 45.0 {
        let delta = 90.0 - contact_angle_deg;
        if delta.abs() <= 1.0e-6 {
            scaled_prod_div23(&[delta, std::f64::consts::PI], &[180.0])
        } else {
            delta.to_radians().sin()
        }
    } else {
        contact_angle_deg.to_radians().cos()
    };
    // Scaled: the formed denominator rho g r landed
    // deep subnormal although the equally tiny
    // numerator makes the rise representable (proof 29).
    ok23(scaled_prod_div23(
        &[2.0, surface_tension_n_m, cos_theta],
        &[density_kg_m3, STANDARD_GRAVITY23, tube_radius_m],
    ))
}

/// Quadratic-drag terminal velocity of a sphere:
/// `sqrt(4 g d (rho_p - rho_f) / (3 Cd rho_f))`, m/s.
pub fn terminal_velocity_sphere23(
    diameter_m: f64,
    particle_density_kg_m3: f64,
    fluid_density_kg_m3: f64,
    drag_coeff: f64,
) -> Option<f64> {
    if !positive23(diameter_m, 1.0e6)
        || !positive23(particle_density_kg_m3, 1.0e7)
        || !positive23(fluid_density_kg_m3, 1.0e6)
        || particle_density_kg_m3 <= fluid_density_kg_m3
        || !positive23(drag_coeff, 100.0)
    {
        return None;
    }
    // Sqrt of scaled sides: the formed denominator
    // underflowed to a false inf although the root of
    // the ratio is representable (proof 29).
    ok23(scaled_prod_div23(
        &[
            (4.0 * STANDARD_GRAVITY23).sqrt(),
            diameter_m.sqrt(),
            (particle_density_kg_m3 - fluid_density_kg_m3).sqrt(),
        ],
        &[3.0f64.sqrt(), drag_coeff.sqrt(), fluid_density_kg_m3.sqrt()],
    ))
}

/// Cavitation number `(p - p_vapour) / (rho v^2 / 2)`.
pub fn cavitation_number23(
    pressure_pa: f64,
    vapour_pressure_pa: f64,
    density_kg_m3: f64,
    velocity_m_s: f64,
) -> Option<f64> {
    if !nonnegative23(pressure_pa, 1.0e12)
        || !nonnegative23(vapour_pressure_pa, 1.0e12)
        || !positive23(density_kg_m3, 1.0e6)
        || !positive23(velocity_m_s, 1.0e6)
    {
        return None;
    }
    // Scaled directly, not via the dynamic pressure:
    // that underflowed to a false zero denominator
    // although 2 dp / (rho v^2) is representable
    // (proof 29).
    ok23(scaled_prod_div23(
        &[2.0, pressure_pa - vapour_pressure_pa],
        &[density_kg_m3, velocity_m_s, velocity_m_s],
    ))
}

/// Peclet number for plug-flow dispersion, `v L / D_ax`.
pub fn peclet_number23(velocity_m_s: f64, length_m: f64, dispersion_m2_s: f64) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6)
        || !nonnegative23(length_m, 1.0e9)
        || !positive23(dispersion_m2_s, 1.0e9)
    {
        return None;
    }
    // Scaled: v L landed deep subnormal although
    // 1/D restores range (proof 29).
    ok23(scaled_prod_div23(
        &[velocity_m_s, length_m],
        &[dispersion_m2_s],
    ))
}

// ---------------------------------------------------------------------
// Diffusion, sedimentation, and separation timing.
// ---------------------------------------------------------------------

/// Fick's first law flux `-D dC/dx`, mol/(m^2 s) when the
/// concentration gradient is in mol/m^4.
pub fn fick_flux23(diffusivity_m2_s: f64, gradient_per_m: f64) -> Option<f64> {
    if !nonnegative23(diffusivity_m2_s, 1.0e3) || !finite_in23(gradient_per_m, -1.0e15, 1.0e15) {
        return None;
    }
    ok23(-diffusivity_m2_s * gradient_per_m)
}

/// Einstein root-mean-square displacement in `dimensions`
/// (1, 2, or 3): `sqrt(2 d D t)`, metres.
pub fn diffusion_rms_displacement23(
    diffusivity_m2_s: f64,
    elapsed_secs: f64,
    dimensions: i64,
) -> Option<f64> {
    let d = count_in23(dimensions, 1, 3)? as f64;
    if !nonnegative23(diffusivity_m2_s, 1.0e3) || !nonnegative23(elapsed_secs, 1.0e15) {
        return None;
    }
    // Sqrt of scaled sides: 2 d D t landed deep
    // subnormal although its root is normal (proof 29).
    ok23(scaled_prod_div23(
        &[
            (2.0 * d).sqrt(),
            diffusivity_m2_s.sqrt(),
            elapsed_secs.sqrt(),
        ],
        &[],
    ))
}

/// Characteristic diffusion time over a length in one
/// dimension, `L^2 / (2D)`, seconds.
pub fn diffusion_time23(length_m: f64, diffusivity_m2_s: f64) -> Option<f64> {
    if !nonnegative23(length_m, 1.0e9) || !positive23(diffusivity_m2_s, 1.0e3) {
        return None;
    }
    // Scaled with L^2 expanded: L / D overflowed
    // although L^2/(2D) is just inside f64 range, and
    // L^2 underflows for tiny L (proof 32).
    ok23(scaled_prod_div23(
        &[length_m, length_m],
        &[2.0, diffusivity_m2_s],
    ))
}

/// Time for the RMS displacement to reach a length in
/// `dimensions` dimensions, `L^2 / (2 d D)`, seconds.
pub fn time_to_rms_displacement23(
    length_m: f64,
    diffusivity_m2_s: f64,
    dimensions: i64,
) -> Option<f64> {
    let d = count_in23(dimensions, 1, 3)? as f64;
    if !nonnegative23(length_m, 1.0e9) || !positive23(diffusivity_m2_s, 1.0e3) {
        return None;
    }
    // Scaled, as in diffusion_time23 (proof 32).
    ok23(scaled_prod_div23(
        &[length_m, length_m],
        &[2.0 * d, diffusivity_m2_s],
    ))
}

/// Stokes-Einstein diffusivity `k_B T / (6 pi mu r)`, m^2/s.
pub fn stokes_einstein_diffusivity23(
    temperature_k: f64,
    dynamic_viscosity_pa_s: f64,
    particle_radius_m: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || !positive23(particle_radius_m, 1.0)
    {
        return None;
    }
    // Scaled: k_B T and 6 pi mu r both underflowed
    // (0/0 refusal) although the diffusivity is
    // representable (proof 29).
    ok23(scaled_prod_div23(
        &[BOLTZMANN23, temperature_k],
        &[
            6.0,
            std::f64::consts::PI,
            dynamic_viscosity_pa_s,
            particle_radius_m,
        ],
    ))
}

/// Hydrodynamic radius implied by a measured diffusivity,
/// the inverse of [`stokes_einstein_diffusivity23`], m.
pub fn hydrodynamic_radius23(
    diffusivity_m2_s: f64,
    temperature_k: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !positive23(diffusivity_m2_s, 1.0e3)
        || !positive23(temperature_k, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
    {
        return None;
    }
    // Scaled: k_B T and 6 pi mu D both underflowed
    // (0/0 refusal) although the radius is
    // representable (proof 29).
    ok23(scaled_prod_div23(
        &[BOLTZMANN23, temperature_k],
        &[
            6.0,
            std::f64::consts::PI,
            dynamic_viscosity_pa_s,
            diffusivity_m2_s,
        ],
    ))
}

/// Rotational diffusivity of a sphere,
/// `k_B T / (8 pi mu r^3)`, rad^2/s.
pub fn rotational_diffusivity23(
    temperature_k: f64,
    dynamic_viscosity_pa_s: f64,
    particle_radius_m: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || !positive23(particle_radius_m, 1.0)
    {
        return None;
    }
    // Scaled with r^3 expanded: k_B T underflowed to a
    // false zero although mu r^3 restores range
    // (proof 29).
    ok23(scaled_prod_div23(
        &[BOLTZMANN23, temperature_k],
        &[
            8.0,
            std::f64::consts::PI,
            dynamic_viscosity_pa_s,
            particle_radius_m,
            particle_radius_m,
            particle_radius_m,
        ],
    ))
}

/// Rotational correlation time `1 / (6 D_r)`, seconds.
pub fn rotational_correlation_time23(rotational_diffusivity: f64) -> Option<f64> {
    if !positive23(rotational_diffusivity, 1.0e15) {
        return None;
    }
    ok23(1.0 / (6.0 * rotational_diffusivity))
}

/// Membrane permeability `K D_m / thickness`, m/s, from a
/// partition coefficient and in-membrane diffusivity.
pub fn membrane_permeability23(
    partition_coeff: f64,
    membrane_diffusivity_m2_s: f64,
    thickness_m: f64,
) -> Option<f64> {
    if !nonnegative23(partition_coeff, 1.0e9)
        || !nonnegative23(membrane_diffusivity_m2_s, 1.0e3)
        || !positive23(thickness_m, 1.0e3)
    {
        return None;
    }
    // Scaled: K D_m landed deep subnormal although
    // 1/thickness restores range (proof 29).
    ok23(scaled_prod_div23(
        &[partition_coeff, membrane_diffusivity_m2_s],
        &[thickness_m],
    ))
}

/// Membrane flux `P delta_C`, mol/(m^2 s) for a molar
/// concentration difference.
pub fn membrane_flux23(permeability_m_s: f64, delta_conc_mol_m3: f64) -> Option<f64> {
    if !nonnegative23(permeability_m_s, 1.0e3) || !finite_in23(delta_conc_mol_m3, -1.0e9, 1.0e9) {
        return None;
    }
    ok23(permeability_m_s * delta_conc_mol_m3)
}

/// Diffusion time lag through a membrane slab,
/// `L^2 / (6D)`, seconds.
pub fn membrane_lag_time23(thickness_m: f64, diffusivity_m2_s: f64) -> Option<f64> {
    if !nonnegative23(thickness_m, 1.0e3) || !positive23(diffusivity_m2_s, 1.0e3) {
        return None;
    }
    // Scaled, as in diffusion_time23 (proof 32).
    ok23(scaled_prod_div23(
        &[thickness_m, thickness_m],
        &[6.0, diffusivity_m2_s],
    ))
}

/// van't Hoff osmotic pressure `c R T`, pascals, for a
/// molar concentration in mol/m^3.
pub fn osmotic_pressure23(conc_mol_m3: f64, temperature_k: f64) -> Option<f64> {
    if !nonnegative23(conc_mol_m3, 1.0e9) || !positive23(temperature_k, 1.0e6) {
        return None;
    }
    // Scaled: c R landed subnormal although T restores
    // range (proof 29).
    ok23(scaled_prod_div23(
        &[conc_mol_m3, GAS_CONSTANT23, temperature_k],
        &[],
    ))
}

/// Dialysis half-time for a well-mixed volume exchanging
/// through area `A` at permeability `P` against a sink:
/// `ln2 V / (P A)`, seconds.
pub fn dialysis_half_time23(volume_m3: f64, permeability_m_s: f64, area_m2: f64) -> Option<f64> {
    if !positive23(volume_m3, 1.0e9)
        || !positive23(permeability_m_s, 1.0e3)
        || !positive23(area_m2, 1.0e9)
    {
        return None;
    }
    // Scaled: P A underflowed to a false zero
    // denominator although ln2 V / (P A) is
    // representable (proof 29).
    ok23(scaled_prod_div23(
        &[std::f64::consts::LN_2, volume_m3],
        &[permeability_m_s, area_m2],
    ))
}

/// Stokes sedimentation velocity
/// `2 r^2 (rho_p - rho_f) g / (9 mu)`, m/s; negative when
/// the particle is buoyant and rises.
pub fn stokes_settling_velocity23(
    particle_radius_m: f64,
    particle_density_kg_m3: f64,
    fluid_density_kg_m3: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !positive23(particle_radius_m, 1.0)
        || !positive23(particle_density_kg_m3, 1.0e7)
        || !positive23(fluid_density_kg_m3, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
    {
        return None;
    }
    // Scaled with r^2 expanded: the sequential form
    // overflowed at the density gap although the final
    // radius factor brings the velocity back into
    // range (proof 29).
    ok23(scaled_prod_div23(
        &[
            2.0,
            STANDARD_GRAVITY23,
            particle_radius_m,
            particle_radius_m,
            particle_density_kg_m3 - fluid_density_kg_m3,
        ],
        &[9.0, dynamic_viscosity_pa_s],
    ))
}

/// Time to settle (or rise) a given height at the Stokes
/// velocity, seconds; refuses a neutrally buoyant particle.
pub fn settling_time23(
    height_m: f64,
    particle_radius_m: f64,
    particle_density_kg_m3: f64,
    fluid_density_kg_m3: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !nonnegative23(height_m, 1.0e9) {
        return None;
    }
    if !positive23(particle_radius_m, 1.0)
        || !positive23(particle_density_kg_m3, 1.0e7)
        || !positive23(fluid_density_kg_m3, 1.0e6)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
        || particle_density_kg_m3 == fluid_density_kg_m3
    {
        return None;
    }
    // Scaled directly, not via the Stokes velocity:
    // that can over/underflow although the settling
    // time itself is representable (proof 29).
    ok23(scaled_prod_div23(
        &[height_m, 9.0, dynamic_viscosity_pa_s],
        &[
            2.0,
            STANDARD_GRAVITY23,
            particle_radius_m,
            particle_radius_m,
            (particle_density_kg_m3 - fluid_density_kg_m3).abs(),
        ],
    ))
}

/// Relative centrifugal force (multiples of g) from rotor
/// radius in centimetres and speed in rpm:
/// `1.118e-5 r_cm rpm^2`.
pub fn centrifuge_rcf23(rotor_radius_cm: f64, rpm: f64) -> Option<f64> {
    if !positive23(rotor_radius_cm, 1.0e4) || !nonnegative23(rpm, 1.0e7) {
        return None;
    }
    // Scaled: 1.118e-5 r landed subnormal although
    // rpm^2 restores range (proof 29).
    ok23(scaled_prod_div23(
        &[1.118e-5, rotor_radius_cm, rpm, rpm],
        &[],
    ))
}

/// Rotor speed in rpm for a target RCF at a radius in cm.
pub fn centrifuge_rpm23(rcf: f64, rotor_radius_cm: f64) -> Option<f64> {
    if !nonnegative23(rcf, 1.0e9) || !positive23(rotor_radius_cm, 1.0e4) {
        return None;
    }
    // Root of a ratio, split: the ratio itself overflows
    // for a tiny radius although the root is tame.
    ok23(rcf.sqrt() / (1.118e-5_f64).sqrt() / rotor_radius_cm.sqrt())
}

/// Angular velocity in rad/s from rpm.
pub fn angular_velocity_from_rpm23(rpm: f64) -> Option<f64> {
    if !nonnegative23(rpm, 1.0e7) {
        return None;
    }
    ok23(rpm * 2.0 * std::f64::consts::PI / 60.0)
}

/// Sedimentation coefficient in Svedbergs (1 S = 1e-13 s)
/// from drift velocity at radius `r` spinning at `omega`:
/// `s = v / (omega^2 r)`.
pub fn sedimentation_coefficient_svedberg23(
    velocity_m_s: f64,
    angular_velocity_rad_s: f64,
    radius_m: f64,
) -> Option<f64> {
    if !nonnegative23(velocity_m_s, 1.0e6)
        || !positive23(angular_velocity_rad_s, 1.0e7)
        || !positive23(radius_m, 1.0e3)
    {
        return None;
    }
    // Scaled: omega^2 underflowed to a false zero
    // denominator although the coefficient is
    // representable (proof 29).
    ok23(scaled_prod_div23(
        &[velocity_m_s],
        &[
            angular_velocity_rad_s,
            angular_velocity_rad_s,
            radius_m,
            1.0e-13,
        ],
    ))
}

/// Time to pellet from radius `r1` to `r2` for a particle
/// of sedimentation coefficient `s_svedberg` spinning at
/// `omega`: `ln(r2/r1) / (s omega^2)`, seconds.
pub fn pelleting_time23(
    s_svedberg: f64,
    angular_velocity_rad_s: f64,
    r1_m: f64,
    r2_m: f64,
) -> Option<f64> {
    if !positive23(s_svedberg, 1.0e9)
        || !positive23(angular_velocity_rad_s, 1.0e7)
        || !positive23(r1_m, 1.0e3)
        || !positive23(r2_m, 1.0e3)
        || r2_m <= r1_m
    {
        return None;
    }
    // log_ratio23 keeps ln(r2/r1) when the ratio rounds to
    // 1 + epsilon. Scaled: dividing by s first overflowed
    // although the Svedberg factor and omega^2 restore
    // range (proof 32).
    ok23(scaled_prod_div23(
        &[log_ratio23(r2_m, r1_m)],
        &[
            s_svedberg,
            1.0e-13,
            angular_velocity_rad_s,
            angular_velocity_rad_s,
        ],
    ))
}

/// Smoluchowski electrophoretic mobility
/// `epsilon zeta / mu`, m^2/(V s).
pub fn electrophoretic_mobility23(
    permittivity_f_m: f64,
    zeta_potential_v: f64,
    dynamic_viscosity_pa_s: f64,
) -> Option<f64> {
    if !positive23(permittivity_f_m, 1.0)
        || !finite_in23(zeta_potential_v, -10.0, 10.0)
        || !positive23(dynamic_viscosity_pa_s, 1.0e6)
    {
        return None;
    }
    // Scaled: epsilon zeta landed deep subnormal
    // although 1/mu restores range (proof 29).
    ok23(scaled_prod_div23(
        &[permittivity_f_m, zeta_potential_v],
        &[dynamic_viscosity_pa_s],
    ))
}

/// Migration time over a distance at mobility `mu` in a
/// field `E`: `L / |mu E|`, seconds.
pub fn electrophoresis_time23(
    distance_m: f64,
    mobility_m2_v_s: f64,
    field_v_m: f64,
) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e6)
        || !finite_in23(mobility_m2_v_s, -1.0, 1.0)
        || mobility_m2_v_s == 0.0
        || !positive23(field_v_m, 1.0e9)
    {
        return None;
    }
    // Scaled: mu E landed deep subnormal although the
    // equally tiny distance makes the time tame
    // (proof 29).
    ok23(scaled_prod_div23(
        &[distance_m],
        &[mobility_m2_v_s.abs(), field_v_m],
    ))
}

/// Chromatographic retention factor `k' = (t_R - t_M)/t_M`.
pub fn retention_factor23(retention_secs: f64, dead_time_secs: f64) -> Option<f64> {
    if !nonnegative23(retention_secs, 1.0e12)
        || !positive23(dead_time_secs, 1.0e12)
        || retention_secs < dead_time_secs
    {
        return None;
    }
    ok23((retention_secs - dead_time_secs) / dead_time_secs)
}

/// Retention time from retention factor, `t_M (1 + k')`.
pub fn retention_time23(dead_time_secs: f64, retention_factor: f64) -> Option<f64> {
    if !positive23(dead_time_secs, 1.0e12) || !nonnegative23(retention_factor, 1.0e12) {
        return None;
    }
    ok23(dead_time_secs * (1.0 + retention_factor))
}

/// Selectivity `alpha = k2' / k1'` (later peak over earlier).
pub fn selectivity23(k_earlier: f64, k_later: f64) -> Option<f64> {
    if !positive23(k_earlier, 1.0e12) || !positive23(k_later, 1.0e12) {
        return None;
    }
    ok23(k_later / k_earlier)
}

/// Plate number from half-height width: `5.54 (t_R/w_1/2)^2`.
pub fn plate_number_half_height23(retention_secs: f64, half_height_width_secs: f64) -> Option<f64> {
    if !positive23(retention_secs, 1.0e12) || !positive23(half_height_width_secs, 1.0e12) {
        return None;
    }
    ok23(5.54 * (retention_secs / half_height_width_secs).powi(2))
}

/// Plate number from base width: `16 (t_R/w_b)^2`.
pub fn plate_number_base_width23(retention_secs: f64, base_width_secs: f64) -> Option<f64> {
    if !positive23(retention_secs, 1.0e12) || !positive23(base_width_secs, 1.0e12) {
        return None;
    }
    ok23(16.0 * (retention_secs / base_width_secs).powi(2))
}

/// Height equivalent to a theoretical plate, `L / N`, m.
pub fn hetp23(column_length_m: f64, plate_number: f64) -> Option<f64> {
    if !positive23(column_length_m, 1.0e6) || !positive23(plate_number, 1.0e15) {
        return None;
    }
    ok23(column_length_m / plate_number)
}

/// Peak base width implied by a plate number,
/// `4 t_R / sqrt(N)`, seconds.
pub fn peak_base_width23(retention_secs: f64, plate_number: f64) -> Option<f64> {
    if !positive23(retention_secs, 1.0e12) || !positive23(plate_number, 1.0e15) {
        return None;
    }
    ok23(4.0 * retention_secs / plate_number.sqrt())
}

/// Resolution of two peaks from times and base widths:
/// `2 (t2 - t1) / (w1 + w2)`.
pub fn resolution23(t1_secs: f64, t2_secs: f64, w1_secs: f64, w2_secs: f64) -> Option<f64> {
    if !nonnegative23(t1_secs, 1.0e12)
        || !nonnegative23(t2_secs, 1.0e12)
        || t2_secs < t1_secs
        || !positive23(w1_secs, 1.0e12)
        || !positive23(w2_secs, 1.0e12)
    {
        return None;
    }
    ok23(2.0 * (t2_secs - t1_secs) / (w1_secs + w2_secs))
}

/// Resolution predicted from plate number, selectivity,
/// and the later peak's retention factor:
/// `(sqrt(N)/4) ((alpha-1)/alpha) (k'/(1+k'))`.
pub fn resolution_from_plates23(plate_number: f64, selectivity: f64, k_later: f64) -> Option<f64> {
    if !positive23(plate_number, 1.0e15)
        || !positive23(selectivity, 1.0e12)
        || selectivity < 1.0
        || !positive23(k_later, 1.0e12)
    {
        return None;
    }
    ok23(
        (plate_number.sqrt() / 4.0)
            * ((selectivity - 1.0) / selectivity)
            * (k_later / (1.0 + k_later)),
    )
}

/// Plate number required for a target resolution, the
/// inverse of [`resolution_from_plates23`].
pub fn plates_required23(target_resolution: f64, selectivity: f64, k_later: f64) -> Option<f64> {
    if !positive23(target_resolution, 1.0e6)
        || !positive23(selectivity, 1.0e12)
        || selectivity <= 1.0
        || !positive23(k_later, 1.0e12)
    {
        return None;
    }
    let factor =
        4.0 * target_resolution * (selectivity / (selectivity - 1.0)) * ((1.0 + k_later) / k_later);
    ok23(factor * factor)
}

/// van Deemter plate height `H = A + B/u + C u`, metres,
/// at linear velocity `u` m/s.
pub fn van_deemter_h23(a_m: f64, b_m2_s: f64, c_s: f64, velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(a_m, 1.0)
        || !nonnegative23(b_m2_s, 1.0)
        || !nonnegative23(c_s, 1.0e6)
        || !positive23(velocity_m_s, 1.0e6)
    {
        return None;
    }
    ok23(a_m + b_m2_s / velocity_m_s + c_s * velocity_m_s)
}

/// van Deemter optimum velocity `sqrt(B/C)`, m/s.
pub fn van_deemter_optimum_velocity23(b_m2_s: f64, c_s: f64) -> Option<f64> {
    if !positive23(b_m2_s, 1.0) || !positive23(c_s, 1.0e6) {
        return None;
    }
    ok23(b_m2_s.sqrt() / c_s.sqrt())
}

/// Minimum plate height `A + 2 sqrt(B C)`, metres.
pub fn van_deemter_min_h23(a_m: f64, b_m2_s: f64, c_s: f64) -> Option<f64> {
    if !nonnegative23(a_m, 1.0) || !nonnegative23(b_m2_s, 1.0) || !nonnegative23(c_s, 1.0e6) {
        return None;
    }
    // sqrt(B) sqrt(C): the product B C underflows for
    // tiny B and C although its root does not.
    ok23(a_m + 2.0 * b_m2_s.sqrt() * c_s.sqrt())
}

/// Column void (dead) volume from geometry and porosity:
/// `porosity pi r^2 L`, m^3.
pub fn column_void_volume23(radius_m: f64, length_m: f64, porosity: f64) -> Option<f64> {
    if !positive23(radius_m, 1.0e3) || !positive23(length_m, 1.0e6) || !positive23(porosity, 1.0) {
        return None;
    }
    // Scaled: pi r^2 landed deep subnormal although
    // the column length restores range (proof 29).
    ok23(scaled_prod_div23(
        &[porosity, std::f64::consts::PI, radius_m, radius_m, length_m],
        &[],
    ))
}

/// Gaussian peak height from area and standard deviation:
/// `area / (sigma sqrt(2 pi))`.
pub fn gaussian_peak_height23(area: f64, sigma_secs: f64) -> Option<f64> {
    if !nonnegative23(area, 1.0e15) || !positive23(sigma_secs, 1.0e12) {
        return None;
    }
    ok23(area / (sigma_secs * (2.0 * std::f64::consts::PI).sqrt()))
}

/// Peak tailing factor at 5% height, `(a + b) / (2a)` with
/// front width `a` and back width `b` at that height.
pub fn tailing_factor23(front_width_secs: f64, back_width_secs: f64) -> Option<f64> {
    if !positive23(front_width_secs, 1.0e12) || !positive23(back_width_secs, 1.0e12) {
        return None;
    }
    ok23((front_width_secs + back_width_secs) / (2.0 * front_width_secs))
}

/// Root-mean-square molecular speed `sqrt(3 R T / M)`, m/s,
/// for molar mass in kg/mol.
pub fn rms_molecular_speed23(temperature_k: f64, molar_mass_kg_mol: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e7) || !positive23(molar_mass_kg_mol, 10.0) {
        return None;
    }
    ok23((3.0 * GAS_CONSTANT23 * temperature_k).sqrt() / molar_mass_kg_mol.sqrt())
}

/// Mean molecular speed `sqrt(8 R T / (pi M))`, m/s.
pub fn mean_molecular_speed23(temperature_k: f64, molar_mass_kg_mol: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e7) || !positive23(molar_mass_kg_mol, 10.0) {
        return None;
    }
    ok23(
        (8.0 * GAS_CONSTANT23 * temperature_k / std::f64::consts::PI).sqrt()
            / molar_mass_kg_mol.sqrt(),
    )
}

/// Most probable molecular speed `sqrt(2 R T / M)`, m/s.
pub fn most_probable_speed23(temperature_k: f64, molar_mass_kg_mol: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e7) || !positive23(molar_mass_kg_mol, 10.0) {
        return None;
    }
    ok23((2.0 * GAS_CONSTANT23 * temperature_k).sqrt() / molar_mass_kg_mol.sqrt())
}

/// Graham's law effusion-rate ratio of gas 1 to gas 2,
/// `sqrt(M2 / M1)`.
pub fn graham_effusion_ratio23(molar_mass1_kg_mol: f64, molar_mass2_kg_mol: f64) -> Option<f64> {
    if !positive23(molar_mass1_kg_mol, 10.0) || !positive23(molar_mass2_kg_mol, 10.0) {
        return None;
    }
    ok23(molar_mass2_kg_mol.sqrt() / molar_mass1_kg_mol.sqrt())
}

/// Knudsen diffusivity in a cylindrical pore,
/// `(2r/3) sqrt(8 R T / (pi M))`, m^2/s.
pub fn knudsen_diffusivity23(
    pore_radius_m: f64,
    temperature_k: f64,
    molar_mass_kg_mol: f64,
) -> Option<f64> {
    if !positive23(pore_radius_m, 1.0) {
        return None;
    }
    ok23((2.0 * pore_radius_m / 3.0) * mean_molecular_speed23(temperature_k, molar_mass_kg_mol)?)
}

/// Mean free path `k_B T / (sqrt(2) pi d^2 p)`, metres, for
/// collision diameter `d` at pressure `p`.
pub fn mean_free_path23(
    temperature_k: f64,
    collision_diameter_m: f64,
    pressure_pa: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e7)
        || !positive23(collision_diameter_m, 1.0e-6)
        || !positive23(pressure_pa, 1.0e12)
    {
        return None;
    }
    // Scaled: k_B T underflowed to a false zero
    // although d^2 p restores range (proof 29).
    ok23(scaled_prod_div23(
        &[BOLTZMANN23, temperature_k],
        &[
            std::f64::consts::SQRT_2,
            std::f64::consts::PI,
            collision_diameter_m,
            collision_diameter_m,
            pressure_pa,
        ],
    ))
}

// ---------------------------------------------------------------------
// Chemical and enzyme kinetics.
// ---------------------------------------------------------------------

/// Zero-order concentration `[A]0 - k t`, floored at zero.
pub fn zero_order_conc23(initial: f64, rate_constant: f64, elapsed_secs: f64) -> Option<f64> {
    if !nonnegative23(initial, 1.0e15)
        || !nonnegative23(rate_constant, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    // fma: the formed product rounds onto the initial
    // value and a small positive remainder read as
    // exactly zero (proof 32).
    ok23((-rate_constant).mul_add(elapsed_secs, initial).max(0.0))
}

/// Zero-order half-life `[A]0 / (2k)`, seconds.
pub fn zero_order_half_life23(initial: f64, rate_constant: f64) -> Option<f64> {
    if !positive23(initial, 1.0e15) || !positive23(rate_constant, 1.0e15) {
        return None;
    }
    ok23(initial / (2.0 * rate_constant))
}

/// First-order concentration `[A]0 exp(-k t)`.
pub fn first_order_conc23(initial: f64, rate_constant: f64, elapsed_secs: f64) -> Option<f64> {
    if !nonnegative23(initial, 1.0e15)
        || !nonnegative23(rate_constant, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    // Scaled exponential: exp(-k t) lands subnormal
    // although the initial concentration restores range
    // (proof 30). The exponent product is double-double:
    // formed in f64 at magnitude about 730 it rounded on
    // that grid and the restored result inherited the
    // error (proof 33).
    ok23(scaled_exp_dd23(
        &[initial],
        &[],
        dd_neg23(two_prod23(rate_constant, elapsed_secs)),
    ))
}

/// First-order half-life `ln2 / k`, seconds.
pub fn first_order_half_life23(rate_constant: f64) -> Option<f64> {
    if !positive23(rate_constant, 1.0e15) {
        return None;
    }
    ok23(std::f64::consts::LN_2 / rate_constant)
}

/// Second-order concentration (single reactant, or equal
/// initial concentrations): `[A]0 / (1 + [A]0 k t)`.
pub fn second_order_conc23(initial: f64, rate_constant: f64, elapsed_secs: f64) -> Option<f64> {
    if !nonnegative23(initial, 1.0e15)
        || !nonnegative23(rate_constant, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    ok23(initial / (1.0 + initial * rate_constant * elapsed_secs))
}

/// Second-order half-life `1 / (k [A]0)`, seconds.
pub fn second_order_half_life23(initial: f64, rate_constant: f64) -> Option<f64> {
    if !positive23(initial, 1.0e15) || !positive23(rate_constant, 1.0e15) {
        return None;
    }
    ok23(1.0 / (rate_constant * initial))
}

/// General nth-order concentration for `n != 1`:
/// `[A]^(1-n) = [A]0^(1-n) + (n-1) k t`; `n = 1` reduces
/// to the first-order exponential.
pub fn nth_order_conc23(
    initial: f64,
    rate_constant: f64,
    order: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !positive23(initial, 1.0e15)
        || !nonnegative23(rate_constant, 1.0e15)
        || !nonnegative23(order, 10.0)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    if (order - 1.0).abs() < 1.0e-12 {
        return first_order_conc23(initial, rate_constant, elapsed_secs);
    }
    if rate_constant == 0.0 || elapsed_secs == 0.0 {
        return Some(initial);
    }
    // Log form: [A] = [A]0 * exp(-ln1p(x)/(n-1)) with
    // x = (n-1) k t [A]0^(n-1). The direct inner^(1/(1-n))
    // amplified rounding by 1/|1-n| near n = 1 and
    // overflowed initial^(1-n) for tiny initial at large
    // order, reporting 0 for an unchanged concentration
    // (proof round 12).
    // Double-double throughout: exp(initial.ln() - ...)
    // formed the exponent on the f64 grid at ln(initial)
    // (about -690 for a tiny initial) although the
    // concentration is tame, and log_abs_x cancelled the
    // same way (proof 33). [A] = initial exp(-ln1p(x)/d)
    // with the initial as a scaled prefactor instead.
    let d = order - 1.0;
    let log_abs_x = dd_add23(
        dd_add23(
            dd_add23(ln_dd23(d.abs()), ln_dd23(rate_constant)),
            ln_dd23(elapsed_secs),
        ),
        dd_mul23((d, 0.0), ln_dd23(initial)),
    );
    if d < 0.0 && !dd_positive23(dd_neg23(log_abs_x)) {
        // x <= -1: zero-order-like depletion.
        return Some(0.0);
    }
    let ln1p_x = if d > 0.0 {
        if log_abs_x.0 > 40.0 {
            log_abs_x
        } else if log_abs_x.0 > 0.0 {
            // ln1p(x) = ln x + ln1p(1/x) for x > 1.
            dd_add23(log_abs_x, ln1p_dd23((exp_dd23(dd_neg23(log_abs_x)), 0.0)))
        } else if log_abs_x.0 < -40.0 {
            (exp_dd23(log_abs_x), 0.0)
        } else {
            ln1p_dd23((exp_dd23(log_abs_x), 0.0))
        }
    } else {
        let x = exp_dd23(log_abs_x);
        if x <= 0.5 {
            ln1p_dd23((-x, 0.0))
        } else {
            // 1 - x is Sterbenz-exact on [1/2, 1].
            ln_dd23(1.0 - x)
        }
    };
    ok23(scaled_exp_dd23(
        &[initial],
        &[],
        dd_div23(dd_neg23(ln1p_x), (d, 0.0)),
    ))
}

/// General nth-order half-life. For `n != 1`:
/// `(2^(n-1) - 1) / ((n-1) k [A]0^(n-1))`.
pub fn nth_order_half_life23(initial: f64, rate_constant: f64, order: f64) -> Option<f64> {
    if !positive23(initial, 1.0e15)
        || !positive23(rate_constant, 1.0e15)
        || !nonnegative23(order, 10.0)
    {
        return None;
    }
    if (order - 1.0).abs() < 1.0e-12 {
        return first_order_half_life23(rate_constant);
    }
    // expm1((n-1) ln2) instead of 2^(n-1) - 1, which
    // cancelled near n = 1; log domain for the power of
    // the initial concentration (proof round 12).
    let d = order - 1.0;
    let numerator = (d * std::f64::consts::LN_2).exp_m1();
    // Double-double log sum: -d * ln(initial) cancels the
    // other logs at magnitude about 700 for a tiny
    // initial at large order (proof 33).
    let exponent = dd_sub23(
        dd_sub23(
            dd_sub23(ln_dd23(numerator.abs()), ln_dd23(d.abs())),
            ln_dd23(rate_constant),
        ),
        dd_mul23((d, 0.0), ln_dd23(initial)),
    );
    ok23(exp_dd23(exponent))
}

/// Time for a first-order decay to reach `fraction` of
/// its initial concentration, `-ln(fraction)/k`, seconds.
pub fn first_order_time_to_fraction23(rate_constant: f64, fraction: f64) -> Option<f64> {
    if !positive23(rate_constant, 1.0e15) || !positive23(fraction, 1.0) {
        return None;
    }
    ok23(-fraction.ln() / rate_constant)
}

/// Time for a second-order decay to reach `fraction` of
/// its initial concentration, `(1/fraction - 1)/(k [A]0)`.
pub fn second_order_time_to_fraction23(
    initial: f64,
    rate_constant: f64,
    fraction: f64,
) -> Option<f64> {
    if !positive23(initial, 1.0e15)
        || !positive23(rate_constant, 1.0e15)
        || !positive23(fraction, 1.0)
    {
        return None;
    }
    // (1 - f)/f, not 1/f - 1: the latter cancels at
    // fraction near 1 (proof round 12).
    ok23((1.0 - fraction) / rate_constant / initial / fraction)
}

/// First-order rate constant from two concentrations a
/// known interval apart: `ln(c1/c2) / dt`, 1/s.
pub fn first_order_k_from_two_points23(conc1: f64, conc2: f64, interval_secs: f64) -> Option<f64> {
    if !positive23(conc1, 1.0e15)
        || !positive23(conc2, 1.0e15)
        || conc2 > conc1
        || !positive23(interval_secs, 1.0e15)
    {
        return None;
    }
    // ln1p form when the drop is small; the formed ratio
    // rounds before the log (proof round 12).
    let log_ratio = if conc1 <= 2.0 * conc2 {
        ((conc1 - conc2) / conc2).ln_1p()
    } else {
        conc1.ln() - conc2.ln()
    };
    ok23(log_ratio / interval_secs)
}

/// Second-order rate constant from two concentrations:
/// `(1/c2 - 1/c1) / dt`.
pub fn second_order_k_from_two_points23(conc1: f64, conc2: f64, interval_secs: f64) -> Option<f64> {
    if !positive23(conc1, 1.0e15)
        || !positive23(conc2, 1.0e15)
        || conc2 > conc1
        || !positive23(interval_secs, 1.0e15)
    {
        return None;
    }
    // (c1 - c2)/(c1 c2 dt) as sequential divisions:
    // 1/c2 - 1/c1 cancels for close concentrations.
    ok23((conc1 - conc2) / conc1 / conc2 / interval_secs)
}

/// Concentrations in a consecutive first-order chain
/// A -> B -> C starting from pure A.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConsecutiveChain23 {
    pub a: f64,
    pub b: f64,
    pub c: f64,
}

/// Consecutive-chain concentrations at time `t` for rates
/// `k1` (A->B) and `k2` (B->C); the equal-rate limit
/// `B = A0 k t exp(-k t)` is used when `k1 == k2`.
pub fn consecutive_chain23(
    initial_a: f64,
    k1: f64,
    k2: f64,
    elapsed_secs: f64,
) -> Option<ConsecutiveChain23> {
    if !nonnegative23(initial_a, 1.0e15)
        || !nonnegative23(k1, 1.0e15)
        || !nonnegative23(k2, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    let x = k1 * elapsed_secs;
    let y = k2 * elapsed_secs;
    // Exponent products in double-double for the scaled
    // exponentials: formed in f64 at magnitude about 730
    // they rounded on that grid (proof 33).
    let x_dd = two_prod23(k1, elapsed_secs);
    let y_dd = two_prod23(k2, elapsed_secs);
    let min_dd = if x <= y { x_dd } else { y_dd };
    // Scaled exponentials throughout: exp(-730) lands
    // deep subnormal although the initial concentration
    // restores A (and B) to normal range (proof 32).
    let a = scaled_exp_dd23(&[initial_a], &[], dd_neg23(x_dd));
    // B = A0 k1 (exp(-k1 t) - exp(-k2 t)) / (k2 - k1), in
    // the expm1 form that stays accurate for near-equal
    // rates at any scale. The old absolute 1e-15 threshold
    // treated k1=9e-16, k2=0 as "equal" and fabricated
    // product C that can never form (proof round 7).
    let d = k2 - k1;
    let b = if d == 0.0 {
        scaled_exp_dd23(&[initial_a, k1, elapsed_secs], &[], dd_neg23(x_dd))
    } else {
        // B = A0 k1 exp(-min(x, y)) (-expm1(-|y - x|)) / |d|;
        // for a tiny |d| t the expm1 factor over |d| is
        // t (1 - u/2 + u^2/6 - ...) with u = |d| t, which
        // keeps the k1 t prefactor exact on the subnormal
        // grid.
        let u = d.abs() * elapsed_secs;
        if u < 1.0e-8 {
            scaled_exp_dd23(&[initial_a, k1, elapsed_secs], &[], dd_neg23(min_dd))
                * (1.0 - 0.5 * u + u * u / 6.0)
        } else {
            scaled_exp_dd23(
                &[initial_a, k1, -(-u).exp_m1()],
                &[d.abs()],
                dd_neg23(min_dd),
            )
        }
    };
    // C without the A0 - A - B cancellation, which read
    // a false zero when C is far below the f64 spacing
    // at A0 (proof 32). For small x and y the series
    // C = A0 x y sum_n (-1)^n h_n(x, y)/(n+2)! (h_n the
    // complete homogeneous symmetric polynomial) is
    // exact at the tiny scale; for well-separated rates
    // C = A0 (k2 (1 - e^-x) - k1 (1 - e^-y)) / (k2 - k1)
    // keeps both one-sided extremes honest; for
    // near-equal rates past the series range
    // A0 (1 - e^-x) - B cancels by at most a small
    // factor.
    let c = if x.max(y) <= 0.5 {
        let mut series = 0.0;
        let (mut h_prev2, mut h_prev1) = (1.0, x + y);
        let mut factorial = 2.0;
        let mut sign = 1.0;
        for n in 0..30 {
            let h = match n {
                0 => 1.0,
                1 => x + y,
                _ => {
                    let h = (x + y) * h_prev1 - x * y * h_prev2;
                    h_prev2 = h_prev1;
                    h_prev1 = h;
                    h
                }
            };
            if n > 0 {
                factorial *= (n + 2) as f64;
                sign = -sign;
            }
            series += sign * h / factorial;
        }
        scaled_prod_div23(&[initial_a, k1, k2, elapsed_secs, elapsed_secs], &[]) * series
    } else if d.abs() >= 0.01 * k1.max(k2) {
        let numerator = dd_mul23((k2, 0.0), (-(-x).exp_m1(), 0.0));
        let subtrahend = dd_mul23((k1, 0.0), (-(-y).exp_m1(), 0.0));
        let difference = dd_norm23(numerator.0 - subtrahend.0, numerator.1 - subtrahend.1);
        scaled_prod_div23(&[initial_a, difference.0 + difference.1], &[d])
    } else {
        initial_a * (-(-x).exp_m1()) - b
    }
    .max(0.0);
    if a.is_finite() && b.is_finite() && c.is_finite() {
        Some(ConsecutiveChain23 { a, b, c })
    } else {
        None
    }
}

/// Time of maximum intermediate B in a consecutive chain,
/// `ln(k2/k1) / (k2 - k1)` (`1/k` when the rates are equal).
pub fn consecutive_b_peak_time23(k1: f64, k2: f64) -> Option<f64> {
    if !positive23(k1, 1.0e15) || !positive23(k2, 1.0e15) {
        return None;
    }
    // ln(k2/k1)/(k2-k1) without the absolute near-equal
    // threshold (k1=1e-16, k2=2e-16 are not equal) and
    // without forming k2/k1 when it would overflow.
    let d = k2 - k1;
    if d == 0.0 {
        return ok23(1.0 / k1);
    }
    let ln_ratio = if (d / k1).abs() < 0.5 {
        (d / k1).ln_1p()
    } else {
        k2.ln() - k1.ln()
    };
    ok23(ln_ratio / d)
}

/// Peak intermediate concentration in a consecutive chain.
pub fn consecutive_b_peak_conc23(initial_a: f64, k1: f64, k2: f64) -> Option<f64> {
    if !nonnegative23(initial_a, 1.0e15) || !positive23(k1, 1.0e15) || !positive23(k2, 1.0e15) {
        return None;
    }
    // Closed form B_max = A0 * exp(ln(k1/k2) / (1 - k1/k2)),
    // written -(k2/(k2-k1)) * ln1p((k2-k1)/k1) so near-equal
    // rates keep precision. Evaluating the chain at the
    // peak time refused when that time overflowed (tiny
    // equal rates) although B_max = A0/e is tame (proof 25).
    let exponent = if k1 == k2 {
        (-1.0, 0.0)
    } else {
        let d = k2 - k1;
        // Log-ratio form: (k2-k1)/k1 overflows for a tiny
        // k1 although ln(k2/k1) is tame, and the formed
        // exponential lands subnormal although the initial
        // concentration restores range (proof 30). The
        // log ratio and coefficient are double-double:
        // ln(k2/k1) at about 690 rounded on its f64 grid
        // (proof 33).
        dd_neg23(dd_mul23(
            dd_div23((k2, 0.0), (d, 0.0)),
            log_ratio_dd23(k2, k1),
        ))
    };
    ok23(scaled_exp_dd23(&[initial_a], &[], exponent))
}

/// Reversible first-order A <-> B: equilibrium fraction
/// present as B, `kf / (kf + kr)`.
pub fn reversible_equilibrium_fraction_b23(k_forward: f64, k_reverse: f64) -> Option<f64> {
    if !nonnegative23(k_forward, 1.0e15)
        || !nonnegative23(k_reverse, 1.0e15)
        || k_forward + k_reverse <= 0.0
    {
        return None;
    }
    ok23(k_forward / (k_forward + k_reverse))
}

/// Reversible A <-> B relaxation rate `kf + kr`, 1/s; the
/// approach to equilibrium is exponential at this rate.
pub fn reversible_relaxation_rate23(k_forward: f64, k_reverse: f64) -> Option<f64> {
    if !nonnegative23(k_forward, 1.0e15) || !nonnegative23(k_reverse, 1.0e15) {
        return None;
    }
    ok23(k_forward + k_reverse)
}

/// Concentration of B over time in reversible A <-> B
/// starting from pure A at `initial_a`:
/// `B_eq (1 - exp(-(kf+kr) t))`.
pub fn reversible_b_conc23(
    initial_a: f64,
    k_forward: f64,
    k_reverse: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !nonnegative23(initial_a, 1.0e15) || !nonnegative23(elapsed_secs, 1.0e15) {
        return None;
    }
    let frac = reversible_equilibrium_fraction_b23(k_forward, k_reverse)?;
    let rate = reversible_relaxation_rate23(k_forward, k_reverse)?;
    // For a tiny rate * t the expm1 factor lands deep
    // subnormal although the initial concentration
    // restores range; the factor is rate * t to second
    // order there (proof 30). Otherwise the factor is a
    // plain scaled numerator.
    let x = rate * elapsed_secs;
    if x < 1.0e-8 {
        ok23(scaled_prod_div23(&[initial_a, frac, rate, elapsed_secs], &[]) * (1.0 - 0.5 * x))
    } else {
        ok23(scaled_prod_div23(&[initial_a, frac, -(-x).exp_m1()], &[]))
    }
}

/// Branching fraction of one channel among parallel
/// first-order reactions with the given rate constants;
/// `index` selects the channel. The slice is bounded.
pub fn parallel_branching_fraction23(rates: &[f64], index: i64) -> Option<f64> {
    if rates.is_empty() || rates.len() > MAX_ITEMS23 {
        return None;
    }
    let idx = count_in23(index, 0, rates.len() as i64 - 1)? as usize;
    // Double-double total: the naive sum dropped every
    // small rate below half the running total's spacing
    // (9999 rates of 0.04 against 1e15 vanished, proof
    // 33).
    let mut total = (0.0_f64, 0.0_f64);
    for &r in rates {
        if !nonnegative23(r, 1.0e15) {
            return None;
        }
        total = dd_add23(total, (r, 0.0));
    }
    if total.0 <= 0.0 {
        return None;
    }
    let fraction = dd_div23((rates[idx], 0.0), total);
    ok23(fraction.0 + fraction.1)
}

/// Eyring transition-state rate
/// `(k_B T / h) exp(-dG‡ / (R T))`, 1/s, with the
/// activation free energy in J/mol.
pub fn eyring_rate23(temperature_k: f64, delta_g_activation_j_mol: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6) || !finite_in23(delta_g_activation_j_mol, -1.0e7, 1.0e7) {
        return None;
    }
    // Log domain: the prefactor underflows at tiny T
    // although the Boltzmann factor brings the rate back
    // into range (proof 25). Double-double: ln T at
    // about -690 cancels the activation quotient there
    // (proof 33).
    let ln_prefactor = dd_add23(
        ln_dd23(BOLTZMANN23 / (2.0 * std::f64::consts::PI * HBAR23)),
        ln_dd23(temperature_k),
    );
    let exponent = dd_sub23(
        ln_prefactor,
        dd_prod_div23(
            &[delta_g_activation_j_mol],
            &[GAS_CONSTANT23, temperature_k],
        ),
    );
    ok23(exp_dd23(exponent))
}

/// Activation free energy implied by an Eyring rate, J/mol.
pub fn eyring_delta_g23(temperature_k: f64, rate_per_sec: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6) || !positive23(rate_per_sec, 1.0e30) {
        return None;
    }
    // Log domain: rate/prefactor overflowed (prefactor
    // underflows at tiny T) although the log ratio and
    // dG are representable (proof 25).
    let ln_prefactor =
        (BOLTZMANN23 / (2.0 * std::f64::consts::PI * HBAR23)).ln() + temperature_k.ln();
    ok23(-GAS_CONSTANT23 * temperature_k * (rate_per_sec.ln() - ln_prefactor))
}

/// Activation free energy from enthalpy and entropy,
/// `dH - T dS`, J/mol.
pub fn activation_delta_g23(
    delta_h_j_mol: f64,
    delta_s_j_mol_k: f64,
    temperature_k: f64,
) -> Option<f64> {
    if !finite_in23(delta_h_j_mol, -1.0e7, 1.0e7)
        || !finite_in23(delta_s_j_mol_k, -1.0e5, 1.0e5)
        || !positive23(temperature_k, 1.0e6)
    {
        return None;
    }
    // fma, as in zero_order_conc23 (proof 32).
    ok23((-temperature_k).mul_add(delta_s_j_mol_k, delta_h_j_mol))
}

/// Michaelis-Menten rate `Vmax S / (Km + S)`.
pub fn michaelis_menten_rate23(vmax: f64, km: f64, substrate: f64) -> Option<f64> {
    if !nonnegative23(vmax, 1.0e15) || !positive23(km, 1.0e15) || !nonnegative23(substrate, 1.0e15)
    {
        return None;
    }
    ok23(scaled_prod_div23(&[vmax, substrate], &[km + substrate]))
}

/// Integrated Michaelis-Menten time to consume substrate
/// from `s0` down to `s`:
/// `t = ((s0 - s) + Km ln(s0/s)) / Vmax`, seconds when
/// `Vmax` is per second.
pub fn michaelis_menten_time23(vmax: f64, km: f64, s0: f64, s: f64) -> Option<f64> {
    if !positive23(vmax, 1.0e15)
        || !positive23(km, 1.0e15)
        || !positive23(s0, 1.0e15)
        || !positive23(s, s0)
    {
        return None;
    }
    // Each term scaled by Vmax separately: Km * ln(s0/s)
    // lands deep subnormal although dividing by a tiny
    // Vmax restores range (proof 30).
    ok23(
        scaled_prod_div23(&[s0 - s], &[vmax])
            + scaled_prod_div23(&[km, log_ratio23(s0, s)], &[vmax]),
    )
}

/// Substrate remaining after a given time under
/// Michaelis-Menten kinetics, by bounded bisection on the
/// integrated equation.
pub fn michaelis_menten_substrate_after23(
    vmax: f64,
    km: f64,
    s0: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !positive23(vmax, 1.0e15)
        || !positive23(km, 1.0e15)
        || !positive23(s0, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    if elapsed_secs == 0.0 {
        return Some(s0);
    }
    // Bisect on u = ln(s/s0) over [-800, 0] instead of on s
    // over [s0*1e-15, s0]: the old bracket floor was
    // returned as a clamped answer when the true substrate
    // had decayed far below it (proof round 7). At
    // u = -800 the substrate underflows f64 for every
    // admitted s0, so a longer elapsed time is honestly 0.
    // t(u) = ((s0 - s0 e^u) + km (-u)) / vmax, decreasing
    // in u. The bisection and residual are double-double:
    // s0 * exp(u) landed subnormal at u about -730 although
    // the substrate is representable, and the formed time
    // rounded on its grid at large elapsed (proof 33).
    let residual = |u: (f64, f64)| {
        let expm1_u = if u.0 < -40.0 {
            (-1.0, 0.0)
        } else {
            dd_add23((u.0.exp_m1(), 0.0), (u.0.exp() * u.1, 0.0))
        };
        let consumed = dd_mul23((s0, 0.0), dd_neg23(expm1_u));
        let log_term = dd_mul23((km, 0.0), dd_neg23(u));
        dd_sub23(
            dd_div23(dd_add23(consumed, log_term), (vmax, 0.0)),
            (elapsed_secs, 0.0),
        )
    };
    if !dd_positive23(residual((-800.0, 0.0))) {
        return Some(0.0);
    }
    let (mut lo, mut hi) = ((-800.0f64, 0.0f64), (0.0f64, 0.0f64));
    for _ in 0..200 {
        let mid = dd_scale_pow2_23(dd_add23(lo, hi), -1);
        if dd_positive23(residual(mid)) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ok23(scaled_exp_dd23(
        &[s0],
        &[],
        dd_scale_pow2_23(dd_add23(lo, hi), -1),
    ))
}

/// Turnover number `kcat = Vmax / [E]_total`, 1/s.
pub fn kcat23(vmax: f64, enzyme_total: f64) -> Option<f64> {
    if !nonnegative23(vmax, 1.0e15) || !positive23(enzyme_total, 1.0e15) {
        return None;
    }
    ok23(vmax / enzyme_total)
}

/// Catalytic efficiency `kcat / Km`.
pub fn catalytic_efficiency23(kcat: f64, km: f64) -> Option<f64> {
    if !nonnegative23(kcat, 1.0e15) || !positive23(km, 1.0e15) {
        return None;
    }
    ok23(kcat / km)
}

/// Apparent Km under competitive inhibition,
/// `Km (1 + I/Ki)`; Vmax is unchanged.
pub fn competitive_apparent_km23(km: f64, inhibitor: f64, ki: f64) -> Option<f64> {
    if !positive23(km, 1.0e15) || !nonnegative23(inhibitor, 1.0e15) || !positive23(ki, 1.0e15) {
        return None;
    }
    // km + km*I/ki as a scaled product: forming I/ki
    // overflowed for tiny ki (proof 14), and km/ki lands
    // deep subnormal for a tiny km although I restores
    // range (proof 30).
    ok23(km + scaled_prod_div23(&[km, inhibitor], &[ki]))
}

/// Apparent Vmax under pure noncompetitive inhibition,
/// `Vmax / (1 + I/Ki)`; Km is unchanged.
pub fn noncompetitive_apparent_vmax23(vmax: f64, inhibitor: f64, ki: f64) -> Option<f64> {
    if !nonnegative23(vmax, 1.0e15) || !nonnegative23(inhibitor, 1.0e15) || !positive23(ki, 1.0e15)
    {
        return None;
    }
    // vmax*ki/(ki + I): forming 1 + I/ki overflowed to
    // inf for tiny ki and collapsed the result to 0.
    ok23(scaled_prod_div23(&[vmax, ki], &[ki + inhibitor]))
}

/// Apparent Vmax and Km under uncompetitive inhibition:
/// both divided by `(1 + I/Ki)`. Returns `(vmax_app, km_app)`.
pub fn uncompetitive_apparent23(vmax: f64, km: f64, inhibitor: f64, ki: f64) -> Option<(f64, f64)> {
    if !nonnegative23(vmax, 1.0e15)
        || !positive23(km, 1.0e15)
        || !nonnegative23(inhibitor, 1.0e15)
        || !positive23(ki, 1.0e15)
    {
        return None;
    }
    // Both scaled by ki/(ki + I); the formed factor
    // 1 + I/ki overflowed to inf for tiny ki, collapsing
    // both apparent values to 0 (proof round 12).
    // Scaled: vmax*ki / km*ki underflowed to 0 although
    // the apparent values are representable (proof 25).
    let vmax_app = scaled_prod_div23(&[vmax, ki], &[ki + inhibitor]);
    let km_app = scaled_prod_div23(&[km, ki], &[ki + inhibitor]);
    (vmax_app.is_finite() && km_app.is_finite()).then_some((vmax_app, km_app))
}

/// Cheng-Prusoff Ki from a competitive IC50:
/// `Ki = IC50 / (1 + S/Km)`.
pub fn cheng_prusoff_ki23(ic50: f64, substrate: f64, km: f64) -> Option<f64> {
    if !positive23(ic50, 1.0e15) || !nonnegative23(substrate, 1.0e15) || !positive23(km, 1.0e15) {
        return None;
    }
    ok23(scaled_prod_div23(&[ic50, km], &[km + substrate]))
}

/// Hill response `Vmax S^n / (K^n + S^n)`; `K` is the
/// half-maximal concentration (EC50/K0.5).
pub fn hill_response23(vmax: f64, k_half: f64, hill_n: f64, substrate: f64) -> Option<f64> {
    if !nonnegative23(vmax, 1.0e15)
        || !positive23(k_half, 1.0e15)
        || !positive23(hill_n, 100.0)
        || !nonnegative23(substrate, 1.0e15)
    {
        return None;
    }
    if substrate == 0.0 || vmax == 0.0 {
        return Some(0.0);
    }
    // Log-sigmoid form: the fraction is
    // 1 / (1 + exp(-n * ln(S/K))). Forming the ratio
    // (S/K)^n first overflowed in `vmax * ratio` for a
    // finite-but-huge ratio (1e300), giving inf/inf, and
    // S/K itself can overflow/underflow for extreme K
    // even when n * ln(S/K) is moderate. The sigmoid
    // saturates to exactly 0 or 1 at the extremes.
    // Double-double log ratio: at z about -725 the formed
    // exp(z) landed subnormal and the fraction inherited
    // its grid error although vmax restores range
    // (proof 33).
    let z = dd_mul23((hill_n, 0.0), log_ratio_dd23(substrate, k_half));
    if dd_positive23(z) || z.0 == 0.0 {
        ok23(vmax / (1.0 + exp_dd23(dd_neg23(z))))
    } else {
        ok23(scaled_exp_dd23(&[vmax], &[], z) / (1.0 + exp_dd23(z)))
    }
}

/// Hill coefficient from two fractional responses
/// `f1, f2` at concentrations `s1, s2`:
/// `n = ln( (f2/(1-f2)) / (f1/(1-f1)) ) / ln(s2/s1)`.
pub fn hill_coefficient23(f1: f64, s1: f64, f2: f64, s2: f64) -> Option<f64> {
    if !positive23(f1, 1.0)
        || f1 >= 1.0
        || !positive23(f2, 1.0)
        || f2 >= 1.0
        || !positive23(s1, 1.0e15)
        || !positive23(s2, 1.0e15)
        || s1 == s2
    {
        return None;
    }
    // Log-ratio form: the odds ratio and s2/s1 each
    // overflow/underflow although their logs are tame
    // (proof 25). The log-odds difference is split into
    // log ratios of f and of 1 - f: the formed odds
    // rounded a one-ulp response step away entirely
    // (proof 32, as selection_sweep_time23 in proof 30).
    // The complement log ratio takes its difference as
    // f1 - f2, not (1 - f2) - (1 - f1): the complements
    // round on a coarser grid than f itself when f is
    // small, quantizing the step again.
    let complement_log = if (1.0 - f2) >= 0.5 * (1.0 - f1) && (1.0 - f2) <= 2.0 * (1.0 - f1) {
        ln1p_dd23(dd_div23((f1 - f2, 0.0), (1.0 - f1, 0.0)))
    } else {
        dd_sub23(ln_dd23(1.0 - f2), ln_dd23(1.0 - f1))
    };
    let n = dd_div23(
        dd_sub23(log_ratio_dd23(f2, f1), complement_log),
        log_ratio_dd23(s2, s1),
    );
    ok23(n.0 + n.1)
}

/// Lineweaver-Burk estimates from `(substrate, rate)`
/// points by least squares on the reciprocals. Returns
/// `(vmax, km)`; the slice is bounded and every point must
/// be positive.
pub fn lineweaver_burk23(points: &[(f64, f64)]) -> Option<(f64, f64)> {
    if points.len() < 2 || points.len() > MAX_ITEMS23 {
        return None;
    }
    // Centered sums on reciprocals scaled into (0, 1] by
    // the smallest substrate/rate. Unscaled reciprocals
    // of tiny substrates overflowed the centered squares
    // (substrate ~1e-200 gives dx ~1e200, dx*dx = inf)
    // although (vmax, km) are representable (proof 26).
    // With x = s_min/s and y = v_min/v, the scaled line
    // y = a + b x maps back as vmax = v_min/a,
    // km = b*s_min/a. The reciprocals, means, centered
    // sums, slope and intercept are double-double: with
    // many points clustered at one end and one far point
    // the intercept is about 1e-12 formed by cancelling
    // terms of about 1, and the f64 sums read vmax/km
    // about 2.2e-5 relative off (proof 33).
    let (mut s_min, mut v_min) = (f64::INFINITY, f64::INFINITY);
    for &(s, v) in points {
        if !positive23(s, 1.0e15) || !positive23(v, 1.0e15) {
            return None;
        }
        s_min = s_min.min(s);
        v_min = v_min.min(v);
    }
    let xs: Vec<(f64, f64)> = points
        .iter()
        .map(|&(s, _)| dd_div23((s_min, 0.0), (s, 0.0)))
        .collect();
    let ys: Vec<(f64, f64)> = points
        .iter()
        .map(|&(_, v)| dd_div23((v_min, 0.0), (v, 0.0)))
        .collect();
    let n = (points.len() as f64, 0.0);
    let mean_x = dd_div23(xs.iter().fold((0.0, 0.0), |acc, &x| dd_add23(acc, x)), n);
    let mean_y = dd_div23(ys.iter().fold((0.0, 0.0), |acc, &y| dd_add23(acc, y)), n);
    let (mut sxx, mut sxy) = ((0.0f64, 0.0f64), (0.0f64, 0.0f64));
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let dx = dd_sub23(x, mean_x);
        let dy = dd_sub23(y, mean_y);
        sxx = dd_add23(sxx, dd_mul23(dx, dx));
        sxy = dd_add23(sxy, dd_mul23(dx, dy));
    }
    if sxx.0 <= 0.0 || !sxx.0.is_finite() || !sxy.0.is_finite() {
        return None;
    }
    let slope = dd_div23(sxy, sxx);
    let intercept = dd_sub23(mean_y, dd_mul23(slope, mean_x));
    if !slope.0.is_finite() || !intercept.0.is_finite() || intercept.0 <= 0.0 || slope.0 < 0.0 {
        return None;
    }
    let vmax_dd = dd_div23((v_min, 0.0), intercept);
    let km_dd = dd_div23(dd_mul23(slope, (s_min, 0.0)), intercept);
    let (vmax, km) = (vmax_dd.0 + vmax_dd.1, km_dd.0 + km_dd.1);
    if vmax.is_finite() && vmax > 0.0 && km.is_finite() && km >= 0.0 {
        Some((vmax, km))
    } else {
        None
    }
}

/// Equilibrium constant from standard free energy,
/// `K = exp(-dG / (R T))`.
pub fn equilibrium_constant23(delta_g_j_mol: f64, temperature_k: f64) -> Option<f64> {
    if !finite_in23(delta_g_j_mol, -1.0e7, 1.0e7) || !positive23(temperature_k, 1.0e6) {
        return None;
    }
    // Double-double quotient: formed in f64 at magnitude
    // about 700 it rounded on that grid (proof 33).
    ok23(exp_dd23(dd_neg23(dd_prod_div23(
        &[delta_g_j_mol],
        &[GAS_CONSTANT23, temperature_k],
    ))))
}

/// Standard free energy from an equilibrium constant,
/// `dG = -R T ln K`, J/mol.
pub fn delta_g_from_equilibrium23(k_eq: f64, temperature_k: f64) -> Option<f64> {
    if !positive23(k_eq, 1.0e300) || !positive23(temperature_k, 1.0e6) {
        return None;
    }
    ok23(-GAS_CONSTANT23 * temperature_k * k_eq.ln())
}

/// van't Hoff shift of an equilibrium constant from `t1`
/// to `t2` at constant reaction enthalpy (J/mol):
/// `ln(K2/K1) = -(dH/R)(1/T2 - 1/T1)`.
pub fn vant_hoff_k23(k1: f64, delta_h_j_mol: f64, t1_k: f64, t2_k: f64) -> Option<f64> {
    if !positive23(k1, 1.0e300)
        || !finite_in23(delta_h_j_mol, -1.0e7, 1.0e7)
        || !positive23(t1_k, 1.0e6)
        || !positive23(t2_k, 1.0e6)
    {
        return None;
    }
    // Exponent as a scaled product (the reciprocal
    // difference overflows for tiny temperatures) and a
    // scaled exponential: exp(...) lands subnormal
    // although K1 restores range (proof 30).
    let exponent = dd_prod_div23(
        &[-delta_h_j_mol, t1_k - t2_k],
        &[GAS_CONSTANT23, t1_k, t2_k],
    );
    ok23(scaled_exp_dd23(&[k1], &[], exponent))
}

/// Beer-Lambert absorbance `A = epsilon c l`.
pub fn beer_lambert_absorbance23(
    epsilon_per_mol_m: f64,
    conc_mol_m3: f64,
    path_m: f64,
) -> Option<f64> {
    if !nonnegative23(epsilon_per_mol_m, 1.0e12)
        || !nonnegative23(conc_mol_m3, 1.0e12)
        || !nonnegative23(path_m, 1.0e6)
    {
        return None;
    }
    // Scaled: epsilon * c lands deep subnormal although
    // the path length restores range (proof 30).
    ok23(scaled_prod_div23(
        &[epsilon_per_mol_m, conc_mol_m3, path_m],
        &[],
    ))
}

/// Transmittance from absorbance, `10^-A`.
pub fn transmittance_from_absorbance23(absorbance: f64) -> Option<f64> {
    if !nonnegative23(absorbance, 1.0e6) {
        return None;
    }
    ok23(10.0_f64.powf(-absorbance))
}

/// Absorbance from transmittance, `-log10(T)`.
pub fn absorbance_from_transmittance23(transmittance: f64) -> Option<f64> {
    if !positive23(transmittance, 1.0) {
        return None;
    }
    let log10 = log10_dd23(transmittance);
    ok23(-(log10.0 + log10.1))
}

/// Fraction of a weak acid in its deprotonated form at a
/// given pH: `1 / (1 + 10^(pKa - pH))`.
pub fn acid_deprotonated_fraction23(ph: f64, pka: f64) -> Option<f64> {
    if !finite_in23(ph, -10.0, 30.0) || !finite_in23(pka, -10.0, 30.0) {
        return None;
    }
    ok23(1.0 / (1.0 + 10.0_f64.powf(pka - ph)))
}

/// Henderson-Hasselbalch pH from pKa and the
/// base/acid concentration ratio.
pub fn henderson_hasselbalch_ph23(pka: f64, base_to_acid_ratio: f64) -> Option<f64> {
    if !finite_in23(pka, -10.0, 30.0) || !positive23(base_to_acid_ratio, 1.0e30) {
        return None;
    }
    // Double-double log10: pKa + log10(ratio) cancels at
    // magnitude about 30 for an extreme ratio, and the
    // formed log10 rounded on that grid (proof 33).
    let ph = dd_add23((pka, 0.0), log10_dd23(base_to_acid_ratio));
    ok23(ph.0 + ph.1)
}

/// Catalyst turnover frequency: moles of product per mole
/// of catalyst per second, from a production rate.
pub fn turnover_frequency23(product_rate_mol_s: f64, catalyst_mol: f64) -> Option<f64> {
    if !nonnegative23(product_rate_mol_s, 1.0e15) || !positive23(catalyst_mol, 1.0e15) {
        return None;
    }
    ok23(product_rate_mol_s / catalyst_mol)
}

/// Shared logistic core `K / (1 + ((K - x0)/x0) exp(-r t))`
/// for already-validated inputs (`0 < x0 <= K`, `r, t >= 0`).
/// Evaluated through the log-odds: the odds `(K - x0)/x0`
/// overflow to infinity for a tiny `x0`, and `inf * exp(-r t)`
/// is NaN once the exponential underflows, even though the
/// true value has simply saturated at `K`. With
/// `log_q = ln(odds) - r t` the result is `K / (1 + e^log_q)`,
/// branched so the exponential argument is never positive.
fn logistic_core23(carrying: f64, initial: f64, rate: f64, elapsed: f64) -> Option<f64> {
    if initial == carrying || rate == 0.0 || elapsed == 0.0 {
        return Some(initial);
    }
    // Double-double log-odds: ln(K - x0) - ln(x0) at
    // magnitude about 690 cancelled against rate*elapsed
    // back to a tame population (proof 33).
    let log_odds = log_ratio_dd23(carrying - initial, initial);
    let log_q = dd_sub23(log_odds, two_prod23(rate, elapsed));
    if dd_positive23(log_q) {
        // Scaled exponential: exp(-log_q) lands deep
        // subnormal although the carrying capacity
        // restores range (proof 32).
        ok23(scaled_exp_dd23(&[carrying], &[], dd_neg23(log_q)) / (1.0 + exp_dd23(dd_neg23(log_q))))
    } else {
        ok23(carrying / (1.0 + exp_dd23(log_q)))
    }
}

/// Autocatalytic logistic concentration
/// `K / (1 + ((K - x0)/x0) exp(-r t))`, the solution of
/// `dx/dt = r x (1 - x/K)`; shared with population growth
/// but stated here for A + X -> 2X style kinetics.
pub fn autocatalytic_conc23(
    carrying: f64,
    initial: f64,
    rate: f64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !positive23(carrying, 1.0e15)
        || !positive23(initial, carrying)
        || !nonnegative23(rate, 1.0e15)
        || !nonnegative23(elapsed_secs, 1.0e15)
    {
        return None;
    }
    logistic_core23(carrying, initial, rate, elapsed_secs)
}

// ---------------------------------------------------------------------
// Population and epidemic dynamics.
// ---------------------------------------------------------------------

/// Exponential growth `N0 exp(r t)`; `r` may be negative.
pub fn exponential_growth23(initial: f64, rate: f64, elapsed: f64) -> Option<f64> {
    if !nonnegative23(initial, 1.0e18)
        || !finite_in23(rate, -1.0e6, 1.0e6)
        || !nonnegative23(elapsed, 1.0e12)
    {
        return None;
    }
    // Scaled exponential: exp(r t) lands subnormal
    // although the initial population restores range
    // (proof 30).
    ok23(scaled_exp_dd23(&[initial], &[], two_prod23(rate, elapsed)))
}

/// Doubling time `ln2 / r` for a positive growth rate.
pub fn doubling_time23(rate: f64) -> Option<f64> {
    if !positive23(rate, 1.0e6) {
        return None;
    }
    ok23(std::f64::consts::LN_2 / rate)
}

/// Halving time `ln2 / |r|` for a negative growth rate.
pub fn halving_time23(rate: f64) -> Option<f64> {
    if !finite_in23(rate, -1.0e6, -f64::MIN_POSITIVE) {
        return None;
    }
    ok23(std::f64::consts::LN_2 / rate.abs())
}

/// Growth rate implied by a doubling time, `ln2 / T_d`.
pub fn rate_from_doubling_time23(doubling_time: f64) -> Option<f64> {
    if !positive23(doubling_time, 1.0e12) {
        return None;
    }
    ok23(std::f64::consts::LN_2 / doubling_time)
}

/// Continuous growth rate from two counts an interval
/// apart, `ln(N2/N1) / dt`.
pub fn growth_rate_from_counts23(n1: f64, n2: f64, interval: f64) -> Option<f64> {
    if !positive23(n1, 1.0e18) || !positive23(n2, 1.0e18) || !positive23(interval, 1.0e12) {
        return None;
    }
    ok23(log_ratio23(n2, n1) / interval)
}

/// Compound annual growth rate `(N2/N1)^(1/years) - 1`.
pub fn cagr23(n1: f64, n2: f64, years: f64) -> Option<f64> {
    if !positive23(n1, 1.0e18) || !positive23(n2, 1.0e18) || !positive23(years, 1.0e9) {
        return None;
    }
    // expm1 of the log ratio: forming the power first
    // rounds a tiny growth rate onto the f64 grid at 1
    // (spacing 2.2e-16), and N2/N1 itself can overflow.
    // Double-double log ratio and quotient: at a quotient
    // of about 700 the formed log ratio's grid error was
    // amplified by expm1 into the result (proof 34).
    ok23(expm1_dd23(dd_div23(log_ratio_dd23(n2, n1), (years, 0.0))))
}

/// Logistic population `K / (1 + ((K-N0)/N0) exp(-r t))`.
/// Carrying capacity up to 1e18, matching the other
/// logistic population functions; this previously
/// delegated to the 1e15-capped autocatalytic form and
/// refused large populations the rest of the family
/// accepts. Rate/elapsed caps are the ones the
/// delegation previously imposed.
pub fn logistic_population23(
    carrying_capacity: f64,
    initial: f64,
    rate: f64,
    elapsed: f64,
) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18)
        || !positive23(initial, carrying_capacity)
        || !nonnegative23(rate, 1.0e15)
        || !nonnegative23(elapsed, 1.0e15)
    {
        return None;
    }
    logistic_core23(carrying_capacity, initial, rate, elapsed)
}

/// Logistic inflection time `ln((K-N0)/N0) / r`, when the
/// population passes `K/2` growing fastest; negative if it
/// started above `K/2`.
pub fn logistic_inflection_time23(carrying_capacity: f64, initial: f64, rate: f64) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18)
        || !positive23(initial, carrying_capacity)
        || initial >= carrying_capacity
        || !positive23(rate, 1.0e6)
    {
        return None;
    }
    // Log-ratio form: (K - N0)/N0 overflows for tiny N0
    // although its logarithm is tame.
    let time = dd_div23(
        log_ratio_dd23(carrying_capacity - initial, initial),
        (rate, 0.0),
    );
    ok23(time.0 + time.1)
}

/// Maximum logistic growth rate `r K / 4`, at `N = K/2`.
pub fn logistic_max_growth_rate23(carrying_capacity: f64, rate: f64) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18) || !positive23(rate, 1.0e6) {
        return None;
    }
    ok23(rate * carrying_capacity / 4.0)
}

/// Time for a logistic population to reach `fraction` of
/// carrying capacity.
pub fn logistic_time_to_fraction23(
    carrying_capacity: f64,
    initial: f64,
    rate: f64,
    fraction: f64,
) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18)
        || !positive23(initial, carrying_capacity)
        || initial >= carrying_capacity
        || !positive23(rate, 1.0e6)
        || !positive23(fraction, 1.0)
        || fraction >= 1.0
    {
        return None;
    }
    // Log-odds throughout: the formed odds overflow when
    // the initial population is subnormal (proof 14).
    // Double-double log-odds: at extreme odds the two
    // terms are about +690.8 and -690.8 and cancel to a
    // tiny time the f64 grid at 690 cannot represent
    // (proof 33).
    let log_odds0 = log_ratio_dd23(carrying_capacity - initial, initial);
    let log_odds_target = log_ratio_dd23(fraction, 1.0 - fraction);
    let time = dd_div23(dd_add23(log_odds0, log_odds_target), (rate, 0.0));
    ok23(time.0 + time.1)
}

/// Gompertz population `K exp(-b exp(-r t))`.
pub fn gompertz_population23(
    carrying_capacity: f64,
    b: f64,
    rate: f64,
    elapsed: f64,
) -> Option<f64> {
    if !positive23(carrying_capacity, 1.0e18)
        || !positive23(b, 1.0e9)
        || !nonnegative23(rate, 1.0e6)
        || !nonnegative23(elapsed, 1.0e12)
    {
        return None;
    }
    // Scaled exponential: the outer exp lands deep
    // subnormal although the carrying capacity restores
    // range (proof 32).
    ok23(scaled_exp_dd23(
        &[carrying_capacity],
        &[],
        dd_neg23(two_prod23(b, exp_dd23(dd_neg23(two_prod23(rate, elapsed))))),
    ))
}

/// Gompertz inflection time `ln(b) / r`, where the
/// population is `K/e`.
pub fn gompertz_inflection_time23(b: f64, rate: f64) -> Option<f64> {
    if !positive23(b, 1.0e9) || !positive23(rate, 1.0e6) {
        return None;
    }
    ok23(b.ln() / rate)
}

/// Lotka-Volterra coexistence equilibrium
/// `(gamma/delta, alpha/beta)` for prey growth `alpha`,
/// predation `beta`, predator death `gamma`, conversion
/// `delta`. Returns `(prey, predator)`.
pub fn lotka_volterra_equilibrium23(
    alpha: f64,
    beta: f64,
    gamma: f64,
    delta: f64,
) -> Option<(f64, f64)> {
    if !positive23(alpha, 1.0e9)
        || !positive23(beta, 1.0e9)
        || !positive23(gamma, 1.0e9)
        || !positive23(delta, 1.0e9)
    {
        return None;
    }
    let prey = gamma / delta;
    let predator = alpha / beta;
    (prey.is_finite() && predator.is_finite()).then_some((prey, predator))
}

/// Linearised Lotka-Volterra oscillation period near
/// coexistence, `2 pi / sqrt(alpha gamma)`.
pub fn lotka_volterra_period23(alpha: f64, gamma: f64) -> Option<f64> {
    if !positive23(alpha, 1.0e9) || !positive23(gamma, 1.0e9) {
        return None;
    }
    // Root split: alpha * gamma underflows to a false
    // zero denominator (proof 30).
    ok23(2.0 * std::f64::consts::PI / alpha.sqrt() / gamma.sqrt())
}

/// Euler-Lotka approximation `r = ln(R0) / T` from net
/// reproductive rate and mean generation time.
pub fn euler_lotka_rate23(r0: f64, generation_time: f64) -> Option<f64> {
    if !positive23(r0, 1.0e12) || !positive23(generation_time, 1.0e12) {
        return None;
    }
    ok23(r0.ln() / generation_time)
}

/// Net reproductive rate from growth rate and generation
/// time, `R0 = exp(r T)`.
pub fn r0_from_rate_and_generation23(rate: f64, generation_time: f64) -> Option<f64> {
    if !finite_in23(rate, -1.0e6, 1.0e6) || !positive23(generation_time, 1.0e12) {
        return None;
    }
    // Double-double product: the formed exponent at
    // magnitude about 700 rounded on its f64 grid and
    // bounded the result near 1e-13 relative (proof 34).
    ok23(exp_dd23(two_prod23(rate, generation_time)))
}

/// Basic reproduction number of an SIR model,
/// `R0 = beta / gamma`.
pub fn sir_r0_23(beta: f64, gamma: f64) -> Option<f64> {
    if !nonnegative23(beta, 1.0e9) || !positive23(gamma, 1.0e9) {
        return None;
    }
    ok23(beta / gamma)
}

/// Herd-immunity threshold `1 - 1/R0` (zero when R0 <= 1).
pub fn herd_immunity_threshold23(r0: f64) -> Option<f64> {
    if !nonnegative23(r0, 1.0e12) {
        return None;
    }
    if r0 <= 1.0 {
        return Some(0.0);
    }
    // (R0 - 1)/R0, not 1 - 1/R0: at R0 = 1 + EPSILON the
    // latter rounds 1/R0 to 1 and reports a zero threshold
    // for a threshold of EPSILON. The subtraction is exact
    // (Sterbenz) for R0 in [1, 2], where it matters.
    ok23((r0 - 1.0) / r0)
}

/// Critical vaccination coverage for a vaccine of given
/// efficacy, `(1 - 1/R0) / efficacy`; can exceed 1, meaning
/// elimination by that vaccine alone is impossible.
pub fn critical_vaccination_coverage23(r0: f64, efficacy: f64) -> Option<f64> {
    if !positive23(efficacy, 1.0) {
        return None;
    }
    ok23(herd_immunity_threshold23(r0)? / efficacy)
}

/// Effective reproduction number under an immune fraction,
/// `R0 (1 - immune)`.
pub fn effective_r23(r0: f64, immune_fraction: f64) -> Option<f64> {
    if !nonnegative23(r0, 1.0e12) || !fraction23(immune_fraction) {
        return None;
    }
    ok23(r0 * (1.0 - immune_fraction))
}

/// SIR final attack rate: the nonzero root of
/// `z = 1 - exp(-R0 z)`, by bounded bisection (zero when
/// `R0 <= 1` and the initial infected fraction is ignored).
pub fn sir_final_size23(r0: f64) -> Option<f64> {
    if !nonnegative23(r0, 1.0e12) {
        return None;
    }
    if r0 <= 1.0 {
        return Some(0.0);
    }
    let (mut lo, mut hi) = (0.0_f64, 1.0_f64);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        // Residual sign without cancellation: for
        // mid < 1/2, 1 - exp(-R0 mid) > mid exactly when
        // R0 - 1 exceeds -ln(1-mid)/mid - 1, whose series
        // keeps the sign at the z ~ 2(R0-1) scale near
        // R0 = 1, where comparing the formed sides was
        // rounding noise (the root read about 1e-4
        // relative short at R0 = 1 + 1e-12, proof 34;
        // proof 12 for the expm1 form above 1/2).
        let positive = if mid < 0.5 {
            dd_positive23(dd_sub23((r0 - 1.0, 0.0), neg_ln1m_series_dd23(mid)))
        } else {
            -(-r0 * mid).exp_m1() > mid
        };
        if positive {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ok23(0.5 * (lo + hi))
}

/// Peak infected fraction in an SIR epidemic starting
/// essentially fully susceptible:
/// `I_max = 1 - (1 + ln R0) / R0` (zero when R0 <= 1).
pub fn sir_peak_prevalence23(r0: f64) -> Option<f64> {
    if !nonnegative23(r0, 1.0e12) {
        return None;
    }
    if r0 <= 1.0 {
        return Some(0.0);
    }
    // (R0 - 1 - ln R0)/R0, not 1 - (1 + ln R0)/R0: near
    // R0 = 1 the peak is ~(R0-1)^2/2, far below the f64
    // spacing at 1, so the latter rounds to exactly 0.
    // For small x = R0 - 1 even x - ln_1p(x) cancels, so
    // use its series x^2/2 - x^3/3 + x^4/4 - ... there.
    let x = r0 - 1.0;
    let numerator = if x <= 0.01 {
        // Horner form of x^2 * (1/2 - x/3 + x^2/4 - ...);
        // at x <= 0.01 the first omitted term is below
        // 1e-18 relative.
        let series = 1.0 / 2.0
            + x * (-1.0 / 3.0
                + x * (1.0 / 4.0
                    + x * (-1.0 / 5.0
                        + x * (1.0 / 6.0
                            + x * (-1.0 / 7.0
                                + x * (1.0 / 8.0 + x * (-1.0 / 9.0 + x * (1.0 / 10.0))))))));
        x * x * series
    } else if r0 <= 2.0 {
        x - x.ln_1p()
    } else {
        x - r0.ln()
    };
    ok23(numerator / r0)
}

/// Early exponential growth rate of an SIR epidemic,
/// `gamma (R0 - 1)`.
pub fn sir_early_growth_rate23(beta: f64, gamma: f64) -> Option<f64> {
    if !nonnegative23(beta, 1.0e9) || !positive23(gamma, 1.0e9) {
        return None;
    }
    ok23(beta - gamma)
}

/// Epidemic doubling time from `R` and a fixed generation
/// interval, `Tg ln2 / ln R` (needs R > 1).
pub fn epidemic_doubling_time23(r: f64, generation_interval: f64) -> Option<f64> {
    if !positive23(r, 1.0e12) || r <= 1.0 || !positive23(generation_interval, 1.0e12) {
        return None;
    }
    ok23(generation_interval * std::f64::consts::LN_2 / r.ln())
}

/// `R` implied by an observed doubling time and a fixed
/// generation interval, `exp(Tg ln2 / T_d)`.
pub fn r_from_doubling_time23(doubling_time: f64, generation_interval: f64) -> Option<f64> {
    if !positive23(doubling_time, 1.0e12) || !positive23(generation_interval, 1.0e12) {
        return None;
    }
    // Double-double quotient, as r0_from_rate_and_
    // generation23: the formed exponent at magnitude
    // about 700 rounded on its f64 grid (proof 34).
    ok23(exp_dd23(dd_div23(
        dd_mul23(LN_2_DD23, (generation_interval, 0.0)),
        (doubling_time, 0.0),
    )))
}

/// Summary of a deterministic SIR/SEIR integration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EpidemicSummary23 {
    pub peak_infected_fraction: f64,
    pub peak_time: f64,
    pub final_attack_rate: f64,
    pub final_susceptible_fraction: f64,
}

/// Integrate the SIR ODEs (fractions, RK4, bounded steps)
/// from `initial_infected` with the rest susceptible, over
/// `duration` in the same time unit as `1/gamma`.
pub fn simulate_sir23(
    beta: f64,
    gamma: f64,
    initial_infected: f64,
    duration: f64,
    steps: i64,
) -> Option<EpidemicSummary23> {
    if !nonnegative23(beta, 1.0e9)
        || !positive23(gamma, 1.0e9)
        || !positive23(initial_infected, 1.0)
        || initial_infected >= 1.0
        || !positive23(duration, 1.0e12)
    {
        return None;
    }
    let n = count_in23(steps, 1, MAX_SIM_STEPS23)? as usize;
    let dt = duration / n as f64;
    // Refuse step sizes RK4 cannot integrate honestly;
    // clamping an exploded step into [0,1] fabricates a
    // plausible summary (R0=10 in 1 step read as no spread).
    if dt * (beta + gamma) > 1.0 {
        return None;
    }
    // The removed compartment is tracked explicitly:
    // s = 1 - i0 rounds to exactly 1 for a tiny i0, so
    // an attack rate formed as 1 - s read a false zero
    // (proof 32).
    let (mut s, mut i, mut r) = (1.0 - initial_infected, initial_infected, 0.0);
    let deriv = |s: f64, i: f64| (-beta * s * i, beta * s * i - gamma * i, gamma * i);
    let (mut peak_i, mut peak_t) = (i, 0.0);
    for step in 1..=n {
        let (ds1, di1, dr1) = deriv(s, i);
        let (ds2, di2, dr2) = deriv(s + 0.5 * dt * ds1, i + 0.5 * dt * di1);
        let (ds3, di3, dr3) = deriv(s + 0.5 * dt * ds2, i + 0.5 * dt * di2);
        let (ds4, di4, dr4) = deriv(s + dt * ds3, i + dt * di3);
        s += dt * (ds1 + 2.0 * ds2 + 2.0 * ds3 + ds4) / 6.0;
        i += dt * (di1 + 2.0 * di2 + 2.0 * di3 + di4) / 6.0;
        r += dt * (dr1 + 2.0 * dr2 + 2.0 * dr3 + dr4) / 6.0;
        if !s.is_finite() || !i.is_finite() || !r.is_finite() {
            return None;
        }
        s = s.clamp(0.0, 1.0);
        i = i.clamp(0.0, 1.0);
        r = r.clamp(0.0, 1.0);
        if i > peak_i {
            peak_i = i;
            peak_t = step as f64 * dt;
        }
    }
    Some(EpidemicSummary23 {
        peak_infected_fraction: peak_i,
        peak_time: peak_t,
        final_attack_rate: (i + r).clamp(0.0, 1.0),
        final_susceptible_fraction: s,
    })
}

/// Integrate the SEIR ODEs (fractions, RK4, bounded steps)
/// with latent rate `sigma` (1/incubation period).
pub fn simulate_seir23(
    beta: f64,
    sigma: f64,
    gamma: f64,
    initial_infected: f64,
    duration: f64,
    steps: i64,
) -> Option<EpidemicSummary23> {
    if !nonnegative23(beta, 1.0e9)
        || !positive23(sigma, 1.0e9)
        || !positive23(gamma, 1.0e9)
        || !positive23(initial_infected, 1.0)
        || initial_infected >= 1.0
        || !positive23(duration, 1.0e12)
    {
        return None;
    }
    let n = count_in23(steps, 1, MAX_SIM_STEPS23)? as usize;
    let dt = duration / n as f64;
    if dt * (beta + sigma + gamma) > 1.0 {
        return None;
    }
    // Removed compartment tracked explicitly, as in
    // simulate_sir23 (proof 32).
    let (mut s, mut e, mut i, mut r) = (1.0 - initial_infected, 0.0, initial_infected, 0.0);
    let deriv = |s: f64, e: f64, i: f64| {
        (
            -beta * s * i,
            beta * s * i - sigma * e,
            sigma * e - gamma * i,
            gamma * i,
        )
    };
    let (mut peak_i, mut peak_t) = (i, 0.0);
    for step in 1..=n {
        let (ds1, de1, di1, dr1) = deriv(s, e, i);
        let (ds2, de2, di2, dr2) =
            deriv(s + 0.5 * dt * ds1, e + 0.5 * dt * de1, i + 0.5 * dt * di1);
        let (ds3, de3, di3, dr3) =
            deriv(s + 0.5 * dt * ds2, e + 0.5 * dt * de2, i + 0.5 * dt * di2);
        let (ds4, de4, di4, dr4) = deriv(s + dt * ds3, e + dt * de3, i + dt * di3);
        s += dt * (ds1 + 2.0 * ds2 + 2.0 * ds3 + ds4) / 6.0;
        e += dt * (de1 + 2.0 * de2 + 2.0 * de3 + de4) / 6.0;
        i += dt * (di1 + 2.0 * di2 + 2.0 * di3 + di4) / 6.0;
        r += dt * (dr1 + 2.0 * dr2 + 2.0 * dr3 + dr4) / 6.0;
        if !s.is_finite() || !e.is_finite() || !i.is_finite() || !r.is_finite() {
            return None;
        }
        s = s.clamp(0.0, 1.0);
        e = e.clamp(0.0, 1.0);
        i = i.clamp(0.0, 1.0);
        r = r.clamp(0.0, 1.0);
        if i > peak_i {
            peak_i = i;
            peak_t = step as f64 * dt;
        }
    }
    Some(EpidemicSummary23 {
        peak_infected_fraction: peak_i,
        peak_time: peak_t,
        final_attack_rate: (e + i + r).clamp(0.0, 1.0),
        final_susceptible_fraction: s,
    })
}

/// Branching-process extinction probability for Poisson
/// offspring with mean `R`: the smallest root of
/// `q = exp(R (q - 1))` when R > 1, else 1. (`1/R` is the
/// geometric-offspring answer; proof round 7.)
pub fn branching_extinction_probability23(r: f64) -> Option<f64> {
    if !nonnegative23(r, 1.0e12) {
        return None;
    }
    if r <= 1.0 {
        return Some(1.0);
    }
    // Bisection on f(q) = exp(R(q-1)) - q over [0, 1/R]:
    // f(0) = exp(-R) > 0 (or underflows to the honest 0
    // root at huge R) and f(1/R) = exp(1-R) - 1/R < 0.
    // Near q = 1 (R just above 1) the residual cancels
    // against its formed sides, so the sign comes from
    // the series for -ln(1-s)/s - 1 at s = 1 - q, as in
    // sir_final_size23 (proof 34; proof 32 for the plain
    // form at a tiny root). The iteration count reaches
    // the root's own scale at large R: q ~ exp(-R) needs
    // about R/ln2 halvings of the [0, 1/R] bracket, and
    // 200 iterations returned the bracket floor about
    // 1.6e-63 at R = 200 for a root of 1.4e-87 (proof
    // 34). Adjacent bracket ends stop the loop early.
    let (mut lo, mut hi) = (0.0f64, 1.0 / r);
    for _ in 0..2048 {
        let mid = 0.5 * (lo + hi);
        if mid == lo || mid == hi {
            break;
        }
        let positive = if mid >= 0.5 {
            dd_positive23(dd_sub23(neg_ln1m_series_dd23(1.0 - mid), (r - 1.0, 0.0)))
        } else {
            (r * (mid - 1.0)).exp() > mid
        };
        if positive {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    ok23(0.5 * (lo + hi))
}

/// Expected total progeny (including the ancestor) of a
/// subcritical branching process, `1 / (1 - R)`, R < 1.
pub fn branching_expected_total23(r: f64) -> Option<f64> {
    if !nonnegative23(r, 1.0) || r >= 1.0 {
        return None;
    }
    ok23(1.0 / (1.0 - r))
}

/// Expected cases in generation `generation` from one
/// ancestor, `R^generation` (generation 0 is the ancestor).
pub fn branching_generation_size23(r: f64, generation: i64) -> Option<f64> {
    let g = count_in23(generation, 0, 10_000)?;
    if !nonnegative23(r, 1.0e12) {
        return None;
    }
    if r == 0.0 {
        return Some(if g == 0 { 1.0 } else { 0.0 });
    }
    // exp(g ln R) in double-double: powi by repeated
    // squaring amplifies each squaring's rounding, and
    // at the generation cap the result near exp(700)
    // read about 3.6e-13 relative short (proof 34).
    ok23(exp_dd23(dd_mul23(ln_dd23(r), (g as f64, 0.0))))
}

/// Gompertz-Makeham mortality hazard `c + a exp(b x)` at
/// age `x`.
pub fn gompertz_makeham_hazard23(a: f64, b: f64, c: f64, age: f64) -> Option<f64> {
    if !nonnegative23(a, 1.0e9)
        || !finite_in23(b, -10.0, 10.0)
        || !nonnegative23(c, 1.0e9)
        || !nonnegative23(age, 1.0e6)
    {
        return None;
    }
    // Scaled exponential: exp(b x) overflows (or lands
    // subnormal) although a brings the hazard back into
    // range (proof 30), and the exponent product is
    // double-double: formed in f64 at magnitude about
    // 700 it rounded on its grid and bounded the hazard
    // near 1e-13 relative (proof 34).
    ok23(c + scaled_exp_dd23(&[a], &[], two_prod23(b, age)))
}

/// Gompertz survival from birth to age `x`:
/// `exp(-(a/b)(exp(b x) - 1))` (Makeham term excluded).
pub fn gompertz_survival23(a: f64, b: f64, age: f64) -> Option<f64> {
    if !nonnegative23(a, 1.0e9) || !positive23(b, 10.0) || !nonnegative23(age, 1.0e6) {
        return None;
    }
    if a == 0.0 || age == 0.0 {
        return Some(1.0);
    }
    // Exponent (a/b)(exp(b*age) - 1), rewritten as
    // a*age * expm1(u)/u with u = b*age: exp(u) - 1
    // vanishes for tiny u (b*age = 1e-18 read as survival
    // 1 instead of exp(-1) when a/b = 1e18), and a/b
    // itself overflows for tiny b. expm1(u)/u -> 1 as
    // u -> 0, and overflow of expm1 at huge u honestly
    // saturates the survival to 0 (a, age > 0 here).
    let u = b * age;
    let exponent = if u == 0.0 {
        a * age
    } else if u > 50.0 {
        // expm1(u) overflows past u ~ 710 although a tiny
        // a * age keeps the exponent tame; the -1 in
        // expm1 is below 2e-22 relative here (proof 30).
        // The exponent product is double-double: formed
        // in f64 at magnitude about 700 it rounded on its
        // grid and bounded the survival near 1e-13
        // relative (proof 34).
        scaled_exp_dd23(&[a, age], &[u], two_prod23(b, age))
    } else if u > 1.0 {
        // As above at moderate u: expm1 of the exact
        // product, scaled so a * age cannot over/underflow
        // the exponent (proof 34).
        scaled_prod_div23(&[a, age, expm1_dd23(two_prod23(b, age))], &[u])
    } else {
        a * age * (u.exp_m1() / u)
    };
    ok23((-exponent).exp())
}

/// Life expectancy from a survivorship curve sampled at
/// equally spaced ages `dt` apart, trapezoidal integral of
/// `l(x)` (starting at `l = 1`). The slice is bounded.
pub fn life_expectancy_from_survival23(survival: &[f64], dt: f64) -> Option<f64> {
    if survival.len() < 2 || survival.len() > MAX_ITEMS23 || !positive23(dt, 1.0e9) {
        return None;
    }
    // A survivorship curve starts at l = 1 and cannot
    // increase; impossible curves integrated to plausible
    // life expectancies (proof 18).
    if !fraction23(survival[0]) || (survival[0] - 1.0).abs() > 1e-9 {
        return None;
    }
    // Double-double area: the naive sum dropped every
    // trapezoid term below half the running total's
    // spacing (thousands of small late terms vanished
    // against a large early area, proof 33).
    let mut area = (0.0_f64, 0.0_f64);
    for pair in survival.windows(2) {
        if !fraction23(pair[0]) || !fraction23(pair[1]) || pair[1] > pair[0] {
            return None;
        }
        area = dd_add23(area, (0.5 * (pair[0] + pair[1]) * dt, 0.0));
    }
    ok23(area.0 + area.1)
}

/// Wright-Fisher one-generation drift variance of an allele
/// frequency, `p (1-p) / (2 Ne)`.
pub fn drift_variance23(p: f64, effective_population: f64) -> Option<f64> {
    if !fraction23(p) || !positive23(effective_population, 1.0e18) {
        return None;
    }
    ok23(p * (1.0 - p) / (2.0 * effective_population))
}

/// Expected heterozygosity after `generations` of drift,
/// `H0 (1 - 1/(2Ne))^t`.
pub fn heterozygosity_after_drift23(
    h0: f64,
    effective_population: f64,
    generations: f64,
) -> Option<f64> {
    if !fraction23(h0)
        || !positive23(effective_population, 1.0e18)
        || !nonnegative23(generations, 1.0e15)
    {
        return None;
    }
    if generations == 0.0 {
        return Some(h0);
    }
    if effective_population < 0.5 {
        // The retention factor 1 - 1/(2Ne) is negative:
        // not a heterozygosity at any positive time, and
        // ln_1p of it read NaN (proof 32).
        return None;
    }
    // ln_1p form: 1 - 1/(2Ne) rounds to 1 for Ne > ~4e15
    // and the drift vanished entirely (proof round 7).
    ok23(scaled_exp_dd23(
        &[h0],
        &[],
        two_prod23(generations, (-1.0 / (2.0 * effective_population)).ln_1p()),
    ))
}

/// Generations for heterozygosity to halve under drift,
/// `ln(1/2) / ln(1 - 1/(2Ne))` (about `1.386 Ne`).
pub fn heterozygosity_half_life_generations23(effective_population: f64) -> Option<f64> {
    if !positive23(effective_population, 1.0e18) || effective_population <= 0.5 {
        return None;
    }
    ok23(std::f64::consts::LN_2 / -(-1.0 / (2.0 * effective_population)).ln_1p())
}

/// Allele frequency under genic selection
/// `dp/dt = s p (1-p)`, solved in closed form.
pub fn selection_allele_frequency23(
    p0: f64,
    selection_coeff: f64,
    generations: f64,
) -> Option<f64> {
    if !positive23(p0, 1.0)
        || p0 >= 1.0
        || !finite_in23(selection_coeff, -100.0, 100.0)
        || !nonnegative23(generations, 1.0e12)
    {
        return None;
    }
    // Logistic of log-odds: forming odds overflowed to
    // inf and saturated p to exactly 1 (or 0) for a
    // representable frequency (proof round 12).
    // Double-double log-odds: ln(p0) at about -690
    // cancelled against selection*generations back to a
    // tame frequency (proof 33).
    let log_odds = dd_add23(
        dd_sub23(ln_dd23(p0), ln_dd23(1.0 - p0)),
        two_prod23(selection_coeff, generations),
    );
    let p = if dd_positive23(log_odds) || log_odds.0 == 0.0 {
        1.0 / (1.0 + exp_dd23(dd_neg23(log_odds)))
    } else {
        let e = exp_dd23(log_odds);
        e / (1.0 + e)
    };
    ok23(p)
}

/// Generations for a selected allele to move from `p0` to
/// `p1` under genic selection.
pub fn selection_sweep_time23(p0: f64, p1: f64, selection_coeff: f64) -> Option<f64> {
    if !positive23(p0, 1.0)
        || p0 >= 1.0
        || !positive23(p1, 1.0)
        || p1 >= 1.0
        || !finite_in23(selection_coeff, -100.0, 100.0)
        || selection_coeff == 0.0
    {
        return None;
    }
    // Difference of log-odds as log ratios: formed
    // logits near -690 quantize a tiny sweep onto their
    // f64 grid spacing (proof 30). The complement log
    // ratio takes its difference as p0 - p1, not
    // (1 - p1) - (1 - p0): the complements round on a
    // coarser grid than p itself when p is small,
    // quantizing a one-ulp step again (proof 33, as
    // Hill in proof 32).
    let complement_log = if (1.0 - p1) >= 0.5 * (1.0 - p0) && (1.0 - p1) <= 2.0 * (1.0 - p0) {
        ln1p_dd23(dd_div23((p0 - p1, 0.0), (1.0 - p0, 0.0)))
    } else {
        dd_sub23(ln_dd23(1.0 - p1), ln_dd23(1.0 - p0))
    };
    let generations = dd_div23(
        dd_sub23(log_ratio_dd23(p1, p0), complement_log),
        (selection_coeff, 0.0),
    );
    // A negative time means the requested direction is
    // impossible for the sign of the selection coefficient.
    if generations.0 < 0.0 {
        return None;
    }
    ok23(generations.0 + generations.1)
}

/// Mutation-selection balance frequency for a deleterious
/// recessive allele, `sqrt(mu / s)`.
pub fn mutation_selection_balance_recessive23(
    mutation_rate: f64,
    selection_coeff: f64,
) -> Option<f64> {
    if !nonnegative23(mutation_rate, 1.0) || !positive23(selection_coeff, 100.0) {
        return None;
    }
    // A balance above 1 is not a frequency (proof 23).
    // Root split: mu / s lands deep subnormal although
    // its root is normal (proof 30).
    let balance = mutation_rate.sqrt() / selection_coeff.sqrt();
    (balance <= 1.0).then(|| ok23(balance)).flatten()
}

/// Mutation-selection balance for a deleterious dominant
/// allele, `mu / s`.
pub fn mutation_selection_balance_dominant23(
    mutation_rate: f64,
    selection_coeff: f64,
) -> Option<f64> {
    if !nonnegative23(mutation_rate, 1.0) || !positive23(selection_coeff, 100.0) {
        return None;
    }
    let balance = mutation_rate / selection_coeff;
    (balance <= 1.0).then(|| ok23(balance)).flatten()
}

/// Hardy-Weinberg genotype frequencies `(AA, Aa, aa)` for
/// allele frequency `p` of A.
pub fn hardy_weinberg23(p: f64) -> Option<(f64, f64, f64)> {
    if !fraction23(p) {
        return None;
    }
    let q = 1.0 - p;
    Some((p * p, 2.0 * p * q, q * q))
}

/// Expected time to the most recent common ancestor of a
/// pair of gene copies, `2 Ne` generations.
pub fn coalescent_pair_tmrca23(effective_population: f64) -> Option<f64> {
    if !positive23(effective_population, 1.0e18) {
        return None;
    }
    ok23(2.0 * effective_population)
}

/// Expected total branch length of a coalescent tree for
/// `sample_size` copies, `4 Ne H_{n-1}` generations.
pub fn coalescent_total_branch_length23(
    effective_population: f64,
    sample_size: i64,
) -> Option<f64> {
    let n = count_in23(sample_size, 2, 1_000_000)?;
    if !positive23(effective_population, 1.0e18) {
        return None;
    }
    let harmonic: f64 = (1..n).map(|k| 1.0 / k as f64).sum();
    ok23(4.0 * effective_population * harmonic)
}

/// Dependency ratio `(young + old) / working_age`.
pub fn dependency_ratio23(young: f64, old: f64, working_age: f64) -> Option<f64> {
    if !nonnegative23(young, 1.0e18)
        || !nonnegative23(old, 1.0e18)
        || !positive23(working_age, 1.0e18)
    {
        return None;
    }
    ok23((young + old) / working_age)
}

// ---------------------------------------------------------------------
// Astrophysical timescales.
// ---------------------------------------------------------------------

/// Schwarzschild radius `2 G M / c^2`, metres.
pub fn schwarzschild_radius23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(2.0 * GRAVITATIONAL_CONSTANT23 * mass_kg / (SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23))
}

/// Photon-sphere radius `3 G M / c^2`, metres.
pub fn photon_sphere_radius23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(3.0 * GRAVITATIONAL_CONSTANT23 * mass_kg / (SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23))
}

/// ISCO radius for a non-spinning black hole, `6 G M / c^2`.
pub fn isco_radius23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(6.0 * GRAVITATIONAL_CONSTANT23 * mass_kg / (SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23))
}

/// Orbital frequency at the ISCO of a non-spinning hole,
/// `c^3 / (6^1.5 2 pi G M)`, Hz.
pub fn isco_orbital_freq23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(
        SPEED_OF_LIGHT23.powi(3)
            / (6.0_f64.powf(1.5) * 2.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * mass_kg),
    )
}

/// Hawking temperature `hbar c^3 / (8 pi G M k_B)`, kelvin.
pub fn hawking_temperature23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    // Scaled: the formed denominator lands subnormal
    // although the temperature is representable
    // (proof 30).
    ok23(scaled_prod_div23(
        &[HBAR23, SPEED_OF_LIGHT23, SPEED_OF_LIGHT23, SPEED_OF_LIGHT23],
        &[
            8.0,
            std::f64::consts::PI,
            GRAVITATIONAL_CONSTANT23,
            mass_kg,
            BOLTZMANN23,
        ],
    ))
}

/// Hawking evaporation lifetime
/// `5120 pi G^2 M^3 / (hbar c^4)`, seconds (greybody-free
/// textbook constant).
pub fn hawking_evaporation_time23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    // Constant folded first, then M thrice: M^3 overflows
    // at the mass cap although the lifetime does not.
    let coeff = 5120.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * GRAVITATIONAL_CONSTANT23
        / HBAR23
        / SPEED_OF_LIGHT23.powi(4);
    ok23(coeff * mass_kg * mass_kg * mass_kg)
}

/// Mass remaining after Hawking evaporation for a given
/// time, from `M^3(t) = M0^3 (1 - t/t_evap)`, kg.
pub fn hawking_mass_after23(mass_kg: f64, elapsed_secs: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) || !nonnegative23(elapsed_secs, 1.0e100) {
        return None;
    }
    // Elapsed fraction computed scaled directly instead
    // of through the formed lifetime, which lands
    // subnormal (or underflows to a false zero, reading
    // zero elapsed time as fully evaporated) although
    // the fraction is tame (proof 30). Same caps and
    // refusals as the lifetime verb.
    let coeff = 5120.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * GRAVITATIONAL_CONSTANT23
        / HBAR23
        / SPEED_OF_LIGHT23.powi(4);
    // Near full evaporation the formed fraction rounds
    // on the grid near 1 and `1 - fraction` inherits
    // that absolute error (and the f64 coefficient's own
    // rounding is larger still), so the remaining
    // fraction is formed in double-double from the
    // exact constants when the elapsed time is within a
    // factor of two of the lifetime (proof 31). Pi is
    // carried past f64 for the same reason.
    let pi_dd = (std::f64::consts::PI, 1.224_646_799_147_353_2e-16);
    let g_squared = two_prod23(GRAVITATIONAL_CONSTANT23, GRAVITATIONAL_CONSTANT23);
    let numerator = dd_mul23(dd_mul23((5120.0, 0.0), pi_dd), g_squared);
    let c_squared = two_prod23(SPEED_OF_LIGHT23, SPEED_OF_LIGHT23);
    let denominator = dd_mul23((HBAR23, 0.0), dd_mul23(c_squared, c_squared));
    let coeff_dd = dd_div23(numerator, denominator);
    let mass_squared = two_prod23(mass_kg, mass_kg);
    let lifetime = dd_mul23(coeff_dd, dd_mul23(mass_squared, (mass_kg, 0.0)));
    if lifetime.0.is_finite()
        && lifetime.0 >= f64::MIN_POSITIVE
        && elapsed_secs >= 0.5 * lifetime.0
        && elapsed_secs <= 2.0 * lifetime.0
    {
        let remaining = (lifetime.0 - elapsed_secs) + lifetime.1;
        if remaining <= 0.0 {
            return Some(0.0);
        }
        let remaining_fraction = dd_div23((remaining, 0.0), lifetime);
        return ok23(mass_kg * (remaining_fraction.0 + remaining_fraction.1).cbrt());
    }
    let fraction = scaled_prod_div23(&[elapsed_secs], &[coeff, mass_kg, mass_kg, mass_kg]);
    if fraction >= 1.0 {
        return Some(0.0);
    }
    ok23(mass_kg * (1.0 - fraction).cbrt())
}

/// Hawking luminosity `hbar c^6 / (15360 pi G^2 M^2)`, watts.
pub fn hawking_luminosity23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    ok23(
        HBAR23 * SPEED_OF_LIGHT23.powi(6)
            / (15360.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23.powi(2) * mass_kg.powi(2)),
    )
}

/// Chirp mass `(m1 m2)^(3/5) / (m1 + m2)^(1/5)`, kg.
pub fn chirp_mass23(m1_kg: f64, m2_kg: f64) -> Option<f64> {
    if !positive23(m1_kg, 1.0e45) || !positive23(m2_kg, 1.0e45) {
        return None;
    }
    // Interleaved: m1 m2 overflows at the cap and
    // underflows for tiny masses.
    ok23(m1_kg.powf(0.6) / (m1_kg + m2_kg).powf(0.2) * m2_kg.powf(0.6))
}

/// Symmetric mass ratio `m1 m2 / (m1 + m2)^2` (max 0.25).
pub fn symmetric_mass_ratio23(m1_kg: f64, m2_kg: f64) -> Option<f64> {
    if !positive23(m1_kg, 1.0e45) || !positive23(m2_kg, 1.0e45) {
        return None;
    }
    let total = m1_kg + m2_kg;
    ok23(m1_kg / total * (m2_kg / total))
}

/// Leading-order time to merger from gravitational-wave
/// frequency `f` for chirp mass `Mc`:
/// `(5/256) (G Mc/c^3)^(-5/3) (pi f)^(-8/3)`, seconds.
pub fn gw_time_to_merger_from_freq23(chirp_mass_kg: f64, gw_freq_hz: f64) -> Option<f64> {
    if !positive23(chirp_mass_kg, 1.0e45) || !positive23(gw_freq_hz, 1.0e12) {
        return None;
    }
    // Log domain: tau^(-5/3) overflows although the
    // frequency factor brings the time back into range
    // (proof 30).
    // Double-double exponent: the log sum cancels at
    // magnitude about 100 (proof 33).
    let ln_tau = dd_sub23(
        dd_add23(ln_dd23(GRAVITATIONAL_CONSTANT23), ln_dd23(chirp_mass_kg)),
        dd_mul23((3.0, 0.0), ln_dd23(SPEED_OF_LIGHT23)),
    );
    let exponent = dd_sub23(
        dd_sub23(
            ln_dd23(5.0 / 256.0),
            dd_mul23(dd_div23((5.0, 0.0), (3.0, 0.0)), ln_tau),
        ),
        dd_mul23(
            dd_div23((8.0, 0.0), (3.0, 0.0)),
            dd_add23(ln_dd23(std::f64::consts::PI), ln_dd23(gw_freq_hz)),
        ),
    );
    ok23(exp_dd23(exponent))
}

/// Gravitational-wave frequency a given time before merger,
/// the inverse of [`gw_time_to_merger_from_freq23`], Hz.
pub fn gw_freq_before_merger23(chirp_mass_kg: f64, secs_before_merger: f64) -> Option<f64> {
    if !positive23(chirp_mass_kg, 1.0e45) || !positive23(secs_before_merger, 1.0e30) {
        return None;
    }
    // tau = G Mc/c^3 underflows for a tiny chirp mass.
    // Split the powers: f = ((5/256)/t)^(3/8) *
    // (G/c^3)^(-5/8) * Mc^(-5/8) / pi.
    ok23(
        ((5.0 / 256.0) / secs_before_merger).powf(3.0 / 8.0)
            * (GRAVITATIONAL_CONSTANT23 / SPEED_OF_LIGHT23.powi(3)).powf(-5.0 / 8.0)
            * chirp_mass_kg.powf(-5.0 / 8.0)
            / std::f64::consts::PI,
    )
}

/// Frequency derivative (chirp rate) of the GW signal:
/// `(96/5) pi^(8/3) (G Mc/c^3)^(5/3) f^(11/3)`, Hz/s.
pub fn gw_chirp_rate23(chirp_mass_kg: f64, gw_freq_hz: f64) -> Option<f64> {
    if !positive23(chirp_mass_kg, 1.0e45) || !positive23(gw_freq_hz, 1.0e12) {
        return None;
    }
    // Log domain: tau^(5/3) underflows to a false zero
    // although f^(11/3) restores range (proof 30).
    let ln_tau = dd_sub23(
        dd_add23(ln_dd23(GRAVITATIONAL_CONSTANT23), ln_dd23(chirp_mass_kg)),
        dd_mul23((3.0, 0.0), ln_dd23(SPEED_OF_LIGHT23)),
    );
    let exponent = dd_add23(
        dd_add23(
            dd_add23(
                dd_sub23(ln_dd23(96.0), ln_dd23(5.0)),
                dd_mul23(
                    dd_div23((8.0, 0.0), (3.0, 0.0)),
                    ln_dd23(std::f64::consts::PI),
                ),
            ),
            dd_mul23(dd_div23((5.0, 0.0), (3.0, 0.0)), ln_tau),
        ),
        dd_mul23(dd_div23((11.0, 0.0), (3.0, 0.0)), ln_dd23(gw_freq_hz)),
    );
    ok23(exp_dd23(exponent))
}

/// Orbital separation at a GW frequency (Kepler):
/// `a = (G M / (pi f)^2)^(1/3)`, metres, total mass `M`.
pub fn gw_separation_from_freq23(total_mass_kg: f64, gw_freq_hz: f64) -> Option<f64> {
    if !positive23(total_mass_kg, 1.0e45) || !positive23(gw_freq_hz, 1.0e12) {
        return None;
    }
    // Cube-root split: (pi f)^2 underflows to a false
    // zero denominator (proof 30).
    ok23(
        GRAVITATIONAL_CONSTANT23.cbrt() * total_mass_kg.cbrt()
            / std::f64::consts::PI.cbrt()
            / gw_freq_hz.cbrt()
            / std::f64::consts::PI.cbrt()
            / gw_freq_hz.cbrt(),
    )
}

/// Peters circular-orbit inspiral time from separation `a`:
/// `5 c^5 a^4 / (256 G^3 m1 m2 (m1+m2))`, seconds.
pub fn gw_inspiral_time_from_separation23(
    m1_kg: f64,
    m2_kg: f64,
    separation_m: f64,
) -> Option<f64> {
    if !positive23(m1_kg, 1.0e45) || !positive23(m2_kg, 1.0e45) || !positive23(separation_m, 1.0e30)
    {
        return None;
    }
    // Scaled with every power expanded: coeff / m1
    // overflowed for a minimum-positive mass although
    // the separation and second mass bring the time
    // back into range, and the denominator product
    // overflows at the mass cap (proof 32).
    ok23(scaled_prod_div23(
        &[
            5.0,
            SPEED_OF_LIGHT23,
            SPEED_OF_LIGHT23,
            SPEED_OF_LIGHT23,
            SPEED_OF_LIGHT23,
            SPEED_OF_LIGHT23,
            separation_m,
            separation_m,
            separation_m,
            separation_m,
        ],
        &[
            256.0,
            GRAVITATIONAL_CONSTANT23,
            GRAVITATIONAL_CONSTANT23,
            GRAVITATIONAL_CONSTANT23,
            m1_kg,
            m2_kg,
            m1_kg + m2_kg,
        ],
    ))
}

/// Order-of-magnitude GW strain amplitude at distance `D`:
/// `h = 4 (G Mc)^(5/3) (pi f)^(2/3) / (c^4 D)`.
pub fn gw_strain_amplitude23(chirp_mass_kg: f64, gw_freq_hz: f64, distance_m: f64) -> Option<f64> {
    if !positive23(chirp_mass_kg, 1.0e45)
        || !positive23(gw_freq_hz, 1.0e12)
        || !positive23(distance_m, 1.0e30)
    {
        return None;
    }
    // Log domain: (G Mc)^(5/3) underflows to a false zero
    // although a tiny distance restores range (proof 30).
    let exponent = dd_sub23(
        dd_sub23(
            dd_add23(
                dd_add23(
                    ln_dd23(4.0),
                    dd_mul23(
                        dd_div23((5.0, 0.0), (3.0, 0.0)),
                        dd_add23(ln_dd23(GRAVITATIONAL_CONSTANT23), ln_dd23(chirp_mass_kg)),
                    ),
                ),
                dd_mul23(
                    dd_div23((2.0, 0.0), (3.0, 0.0)),
                    dd_add23(ln_dd23(std::f64::consts::PI), ln_dd23(gw_freq_hz)),
                ),
            ),
            dd_mul23((4.0, 0.0), ln_dd23(SPEED_OF_LIGHT23)),
        ),
        ln_dd23(distance_m),
    );
    ok23(exp_dd23(exponent))
}

/// Eddington luminosity `4 pi G M m_p c / sigma_T`, watts
/// (pure hydrogen, Thomson opacity).
pub fn eddington_luminosity23(mass_kg: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) {
        return None;
    }
    // Constant folded first: the sequential product
    // underflowed to zero for a tiny mass.
    let coeff =
        4.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * PROTON_MASS23 * SPEED_OF_LIGHT23
            / THOMSON_CROSS_SECTION23;
    ok23(coeff * mass_kg)
}

/// Eddington accretion rate `L_Edd / (eta c^2)`, kg/s.
pub fn eddington_accretion_rate23(mass_kg: f64, efficiency: f64) -> Option<f64> {
    if !positive23(efficiency, 1.0) {
        return None;
    }
    ok23(eddington_luminosity23(mass_kg)? / (efficiency * SPEED_OF_LIGHT23 * SPEED_OF_LIGHT23))
}

/// Salpeter e-folding time for Eddington-limited growth:
/// `(sigma_T c / (4 pi G m_p)) eta/(1-eta)`, seconds
/// (about 50 Myr at eta = 0.1).
pub fn salpeter_time23(efficiency: f64) -> Option<f64> {
    if !positive23(efficiency, 1.0) || efficiency >= 1.0 {
        return None;
    }
    let base = THOMSON_CROSS_SECTION23 * SPEED_OF_LIGHT23
        / (4.0 * std::f64::consts::PI * GRAVITATIONAL_CONSTANT23 * PROTON_MASS23);
    ok23(base * efficiency / (1.0 - efficiency))
}

/// Free-fall (collapse) time of a uniform sphere,
/// `sqrt(3 pi / (32 G rho))`, seconds.
pub fn free_fall_time23(density_kg_m3: f64) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e20) {
        return None;
    }
    ok23(
        (3.0 * std::f64::consts::PI / (32.0 * GRAVITATIONAL_CONSTANT23)).sqrt()
            / density_kg_m3.sqrt(),
    )
}

/// Dynamical time `sqrt(R^3 / (G M))`, seconds.
pub fn dynamical_time23(radius_m: f64, mass_kg: f64) -> Option<f64> {
    if !positive23(radius_m, 1.0e30) || !positive23(mass_kg, 1.0e45) {
        return None;
    }
    // Root split: R^3/(G M) overflows (and G M is
    // subnormal) for a tiny mass.
    // Root split ordered so R * sqrt(R) never forms: it
    // underflows to a false zero although the tiny mass
    // restores range (proof 30).
    ok23(radius_m.sqrt() / mass_kg.sqrt() * radius_m / GRAVITATIONAL_CONSTANT23.sqrt())
}

/// Jeans length `c_s sqrt(pi / (G rho))`, metres.
pub fn jeans_length23(sound_speed_m_s: f64, density_kg_m3: f64) -> Option<f64> {
    if !positive23(sound_speed_m_s, 1.0e9) || !positive23(density_kg_m3, 1.0e20) {
        return None;
    }
    // Root split: G * rho lands subnormal and
    // pi / (G rho) overflows although the sound speed
    // restores range (proof 30).
    ok23(
        sound_speed_m_s * std::f64::consts::PI.sqrt()
            / GRAVITATIONAL_CONSTANT23.sqrt()
            / density_kg_m3.sqrt(),
    )
}

/// Jeans mass `pi^(5/2) c_s^3 / (6 G^(3/2) rho^(1/2))`, kg
/// (the common textbook convention).
pub fn jeans_mass23(sound_speed_m_s: f64, density_kg_m3: f64) -> Option<f64> {
    if !positive23(sound_speed_m_s, 1.0e9) || !positive23(density_kg_m3, 1.0e20) {
        return None;
    }
    // Scaled with c_s^3 expanded: the formed cube
    // underflows to a false zero although the tiny
    // density restores range (proof 30).
    ok23(scaled_prod_div23(
        &[
            std::f64::consts::PI.powf(2.5),
            sound_speed_m_s,
            sound_speed_m_s,
            sound_speed_m_s,
        ],
        &[
            6.0,
            GRAVITATIONAL_CONSTANT23.powf(1.5),
            density_kg_m3.sqrt(),
        ],
    ))
}

/// Kelvin-Helmholtz (gravitational contraction) time
/// `G M^2 / (R L)`, seconds.
pub fn kelvin_helmholtz_time23(mass_kg: f64, radius_m: f64, luminosity_w: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45)
        || !positive23(radius_m, 1.0e30)
        || !positive23(luminosity_w, 1.0e45)
    {
        return None;
    }
    // Interleaved: M^2 and R L both overflow at the caps.
    // Scaled: G * M lands deep subnormal although the
    // radius and second mass factor restore range
    // (proof 30).
    ok23(scaled_prod_div23(
        &[GRAVITATIONAL_CONSTANT23, mass_kg, mass_kg],
        &[radius_m, luminosity_w],
    ))
}

/// Nuclear fuel timescale `eta M c^2 / L`, seconds, for a
/// mass-to-energy conversion fraction `eta`.
pub fn nuclear_timescale23(mass_kg: f64, luminosity_w: f64, eta: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) || !positive23(luminosity_w, 1.0e45) || !positive23(eta, 1.0) {
        return None;
    }
    // Scaled: eta * M lands deep subnormal although c^2
    // restores range (proof 30).
    ok23(scaled_prod_div23(
        &[eta, mass_kg, SPEED_OF_LIGHT23, SPEED_OF_LIGHT23],
        &[luminosity_w],
    ))
}

/// Bondi radius `2 G M / c_s^2`, metres (the convention
/// where the escape speed equals the sound speed).
pub fn bondi_radius23(mass_kg: f64, sound_speed_m_s: f64) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45) || !positive23(sound_speed_m_s, 1.0e9) {
        return None;
    }
    // Scaled: c_s^2 underflows to a false zero
    // denominator (proof 30).
    ok23(scaled_prod_div23(
        &[2.0, GRAVITATIONAL_CONSTANT23, mass_kg],
        &[sound_speed_m_s, sound_speed_m_s],
    ))
}

/// Bondi-Hoyle accretion rate
/// `4 pi lambda G^2 M^2 rho / (c_s^2 + v^2)^(3/2)`, kg/s.
pub fn bondi_accretion_rate23(
    mass_kg: f64,
    density_kg_m3: f64,
    sound_speed_m_s: f64,
    relative_velocity_m_s: f64,
    lambda: f64,
) -> Option<f64> {
    if !positive23(mass_kg, 1.0e45)
        || !nonnegative23(density_kg_m3, 1.0e20)
        || !positive23(sound_speed_m_s, 1.0e9)
        || !nonnegative23(relative_velocity_m_s, 1.0e9)
        || !positive23(lambda, 100.0)
    {
        return None;
    }
    if density_kg_m3 == 0.0 {
        return Some(0.0);
    }
    // Scaled: G * M lands deep subnormal although the
    // equally tiny speed makes GM/speed tame, and M^2
    // overflows at the mass cap (proof 31; hypot keeps
    // c_s^2 from underflowing for a tiny sound speed).
    let speed = sound_speed_m_s.hypot(relative_velocity_m_s);
    ok23(scaled_prod_div23(
        &[
            4.0,
            std::f64::consts::PI,
            lambda,
            density_kg_m3,
            GRAVITATIONAL_CONSTANT23,
            mass_kg,
            GRAVITATIONAL_CONSTANT23,
            mass_kg,
        ],
        &[speed, speed, speed],
    ))
}

/// Radiative cooling time `1.5 k_B T / (n Lambda)`, seconds,
/// for number density `n` (1/m^3) and cooling function
/// `Lambda` in W m^3.
pub fn cooling_time23(
    temperature_k: f64,
    number_density_per_m3: f64,
    cooling_function_w_m3: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e12)
        || !positive23(number_density_per_m3, 1.0e40)
        || !positive23(cooling_function_w_m3, 1.0e-20)
    {
        return None;
    }
    // Scaled: k_B T and n * Lambda both land deep
    // subnormal although their ratio is tame (proof 30).
    ok23(scaled_prod_div23(
        &[1.5, BOLTZMANN23, temperature_k],
        &[number_density_per_m3, cooling_function_w_m3],
    ))
}

/// Recombination time `1 / (n_e alpha)`, seconds.
pub fn recombination_time23(
    electron_density_per_m3: f64,
    recombination_coeff_m3_s: f64,
) -> Option<f64> {
    if !positive23(electron_density_per_m3, 1.0e40)
        || !positive23(recombination_coeff_m3_s, 1.0e-10)
    {
        return None;
    }
    ok23(1.0 / (electron_density_per_m3 * recombination_coeff_m3_s))
}

/// Rigid-body Roche limit
/// `1.26 R_primary (rho_primary/rho_satellite)^(1/3)`, m.
pub fn roche_limit_rigid23(
    primary_radius_m: f64,
    primary_density_kg_m3: f64,
    satellite_density_kg_m3: f64,
) -> Option<f64> {
    if !positive23(primary_radius_m, 1.0e15)
        || !positive23(primary_density_kg_m3, 1.0e9)
        || !positive23(satellite_density_kg_m3, 1.0e9)
    {
        return None;
    }
    // Scaled: the formed product underflows although
    // dividing by the equally tiny satellite cube root
    // restores range (proof 31).
    ok23(scaled_prod_div23(
        &[1.26, primary_radius_m, primary_density_kg_m3.cbrt()],
        &[satellite_density_kg_m3.cbrt()],
    ))
}

/// Fluid Roche limit
/// `2.44 R_primary (rho_primary/rho_satellite)^(1/3)`, m.
pub fn roche_limit_fluid23(
    primary_radius_m: f64,
    primary_density_kg_m3: f64,
    satellite_density_kg_m3: f64,
) -> Option<f64> {
    if !positive23(primary_radius_m, 1.0e15)
        || !positive23(primary_density_kg_m3, 1.0e9)
        || !positive23(satellite_density_kg_m3, 1.0e9)
    {
        return None;
    }
    // Scaled, as in roche_limit_rigid23 (proof 31).
    ok23(scaled_prod_div23(
        &[2.44, primary_radius_m, primary_density_kg_m3.cbrt()],
        &[satellite_density_kg_m3.cbrt()],
    ))
}

/// Hill radius `a (m / (3 M))^(1/3)`, metres.
pub fn hill_radius23(
    semimajor_axis_m: f64,
    body_mass_kg: f64,
    central_mass_kg: f64,
) -> Option<f64> {
    if !positive23(semimajor_axis_m, 1.0e30)
        || !positive23(body_mass_kg, 1.0e45)
        || !positive23(central_mass_kg, 1.0e45)
    {
        return None;
    }
    // Scaled: a * cbrt(body) underflows although
    // dividing by the equally tiny cbrt(3 central)
    // restores range (proof 31).
    ok23(scaled_prod_div23(
        &[semimajor_axis_m, body_mass_kg.cbrt()],
        &[3.0_f64.cbrt(), central_mass_kg.cbrt()],
    ))
}

/// Tidal disruption radius
/// `R_star (M_hole / m_star)^(1/3)`, metres.
pub fn tidal_disruption_radius23(
    star_radius_m: f64,
    star_mass_kg: f64,
    hole_mass_kg: f64,
) -> Option<f64> {
    if !positive23(star_radius_m, 1.0e15)
        || !positive23(star_mass_kg, 1.0e45)
        || !positive23(hole_mass_kg, 1.0e45)
    {
        return None;
    }
    // Scaled: R * cbrt(hole) underflows although
    // dividing by the equally tiny cbrt(star) restores
    // range (proof 31).
    ok23(scaled_prod_div23(
        &[star_radius_m, hole_mass_kg.cbrt()],
        &[star_mass_kg.cbrt()],
    ))
}

/// Breakup (critical) rotation period of a self-gravitating
/// sphere, `2 pi sqrt(R^3 / (G M))`, seconds.
pub fn breakup_period23(radius_m: f64, mass_kg: f64) -> Option<f64> {
    ok23(2.0 * std::f64::consts::PI * dynamical_time23(radius_m, mass_kg)?)
}

/// Synchrotron cooling time of a relativistic electron,
/// `3 mu0 m_e c / (2 sigma_T gamma B^2)`, seconds.
pub fn synchrotron_cooling_time23(lorentz_gamma: f64, magnetic_field_t: f64) -> Option<f64> {
    if !positive23(lorentz_gamma, 1.0e15) || !positive23(magnetic_field_t, 1.0e12) {
        return None;
    }
    // Scaled: the formed denominator underflows although
    // B^2 restores range (proof 31).
    ok23(scaled_prod_div23(
        &[
            3.0,
            VACUUM_PERMEABILITY23,
            ELECTRON_MASS23,
            SPEED_OF_LIGHT23,
        ],
        &[
            2.0,
            THOMSON_CROSS_SECTION23,
            lorentz_gamma,
            magnetic_field_t,
            magnetic_field_t,
        ],
    ))
}

/// Inverse-Compton cooling time
/// `3 m_e c / (4 sigma_T gamma U_rad)`, seconds.
pub fn inverse_compton_cooling_time23(
    lorentz_gamma: f64,
    radiation_energy_density_j_m3: f64,
) -> Option<f64> {
    if !positive23(lorentz_gamma, 1.0e15) || !positive23(radiation_energy_density_j_m3, 1.0e30) {
        return None;
    }
    // Scaled: the formed denominator underflows although
    // the radiation density restores range (proof 31).
    ok23(scaled_prod_div23(
        &[3.0, ELECTRON_MASS23, SPEED_OF_LIGHT23],
        &[
            4.0,
            THOMSON_CROSS_SECTION23,
            lorentz_gamma,
            radiation_energy_density_j_m3,
        ],
    ))
}

/// Gyro (cyclotron) frequency `|q| B / (2 pi m)`, Hz.
pub fn gyro_frequency23(charge_c: f64, magnetic_field_t: f64, mass_kg: f64) -> Option<f64> {
    if !finite_in23(charge_c, -1.0, 1.0)
        || charge_c == 0.0
        || !nonnegative23(magnetic_field_t, 1.0e12)
        || !positive23(mass_kg, 1.0)
    {
        return None;
    }
    // Scaled: |q| B lands deep subnormal although the
    // tiny mass restores range (proof 30).
    ok23(scaled_prod_div23(
        &[charge_c.abs(), magnetic_field_t],
        &[2.0, std::f64::consts::PI, mass_kg],
    ))
}

/// Gyroradius `m v_perp / (|q| B)`, metres.
pub fn gyroradius23(
    mass_kg: f64,
    perpendicular_velocity_m_s: f64,
    charge_c: f64,
    magnetic_field_t: f64,
) -> Option<f64> {
    if !positive23(mass_kg, 1.0)
        || !nonnegative23(perpendicular_velocity_m_s, 1.0e9)
        || !finite_in23(charge_c, -1.0, 1.0)
        || charge_c == 0.0
        || !positive23(magnetic_field_t, 1.0e12)
    {
        return None;
    }
    // Scaled: m v and |q| B both land deep subnormal
    // although their ratio is tame (proof 30).
    ok23(scaled_prod_div23(
        &[mass_kg, perpendicular_velocity_m_s],
        &[charge_c.abs(), magnetic_field_t],
    ))
}

/// Electron plasma frequency
/// `sqrt(n e^2 / (epsilon0 m_e)) / (2 pi)`, Hz.
pub fn plasma_frequency23(electron_density_per_m3: f64) -> Option<f64> {
    if !nonnegative23(electron_density_per_m3, 1.0e40) {
        return None;
    }
    // Root split: n e^2 underflows for a tiny density
    // although the frequency does not.
    ok23(
        electron_density_per_m3.sqrt() * ELEMENTARY_CHARGE23
            / (VACUUM_PERMITTIVITY23 * ELECTRON_MASS23).sqrt()
            / (2.0 * std::f64::consts::PI),
    )
}

/// Debye length `sqrt(epsilon0 k_B T / (n e^2))`, metres.
pub fn debye_length23(temperature_k: f64, electron_density_per_m3: f64) -> Option<f64> {
    if !positive23(temperature_k, 1.0e12) || !positive23(electron_density_per_m3, 1.0e40) {
        return None;
    }
    // Root split: numerator and denominator both
    // underflow (0/0 refusal) although the length is
    // tame (proof 30).
    ok23(
        VACUUM_PERMITTIVITY23.sqrt() * BOLTZMANN23.sqrt() * temperature_k.sqrt()
            / ELEMENTARY_CHARGE23
            / electron_density_per_m3.sqrt(),
    )
}

/// Alfven speed `B / sqrt(mu0 rho)`, m/s.
pub fn alfven_speed23(magnetic_field_t: f64, density_kg_m3: f64) -> Option<f64> {
    if !nonnegative23(magnetic_field_t, 1.0e12) || !positive23(density_kg_m3, 1.0e20) {
        return None;
    }
    // Root split, scaled: B / sqrt(mu0) lands deep
    // subnormal for a subnormal field although dividing
    // by sqrt(rho) restores range (proof 32; mu0 rho is
    // likewise subnormal for tiny rho).
    ok23(scaled_prod_div23(
        &[magnetic_field_t],
        &[VACUUM_PERMEABILITY23.sqrt(), density_kg_m3.sqrt()],
    ))
}

// ---------------------------------------------------------------------
// Geophysical wave timing.
// ---------------------------------------------------------------------

/// Seismic phase travel time `distance / velocity`, seconds.
pub fn seismic_travel_time23(distance_m: f64, velocity_m_s: f64) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e9) || !positive23(velocity_m_s, 1.0e6) {
        return None;
    }
    ok23(distance_m / velocity_m_s)
}

/// S-minus-P interval at a distance for P and S speeds,
/// `d (1/vs - 1/vp)`, seconds (needs vp > vs).
pub fn sp_interval23(distance_m: f64, vp_m_s: f64, vs_m_s: f64) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e9)
        || !positive23(vp_m_s, 1.0e6)
        || !positive23(vs_m_s, 1.0e6)
        || vp_m_s <= vs_m_s
    {
        return None;
    }
    // Factored (vp-vs)/(vs vp): the reciprocal
    // difference cancels for close speeds.
    // Scaled: distance * (vp - vs) lands deep subnormal
    // although dividing by the tiny speeds restores
    // range (proof 30).
    ok23(scaled_prod_div23(
        &[distance_m, vp_m_s - vs_m_s],
        &[vs_m_s, vp_m_s],
    ))
}

/// Hypocentral distance from an S-P interval,
/// `dt / (1/vs - 1/vp)`, metres.
pub fn distance_from_sp_interval23(sp_interval_secs: f64, vp_m_s: f64, vs_m_s: f64) -> Option<f64> {
    if !nonnegative23(sp_interval_secs, 1.0e9)
        || !positive23(vp_m_s, 1.0e6)
        || !positive23(vs_m_s, 1.0e6)
        || vp_m_s <= vs_m_s
    {
        return None;
    }
    // Scaled: dt * vs lands deep subnormal although
    // vp / (vp - vs) restores range (proof 30).
    ok23(scaled_prod_div23(
        &[sp_interval_secs, vs_m_s, vp_m_s],
        &[vp_m_s - vs_m_s],
    ))
}

/// Vp/Vs ratio from Poisson's ratio,
/// `sqrt(2 (1-nu) / (1-2nu))` (sqrt(3) at nu = 0.25).
pub fn vp_vs_ratio_from_poisson23(poisson_ratio: f64) -> Option<f64> {
    if !finite_in23(poisson_ratio, -0.9, 0.499) {
        return None;
    }
    ok23((2.0 * (1.0 - poisson_ratio) / (1.0 - 2.0 * poisson_ratio)).sqrt())
}

/// Poisson's ratio from the Vp/Vs ratio `r`:
/// `(r^2 - 2) / (2 (r^2 - 1))`.
pub fn poisson_from_vp_vs_ratio23(ratio: f64) -> Option<f64> {
    // nu >= -1 needs ratio >= 2/sqrt(3); below that the
    // implied Poisson ratio is physically impossible.
    if !positive23(ratio, 1.0e6) || ratio < 2.0 / 3.0_f64.sqrt() {
        return None;
    }
    // fma: r^2 - 2 cancels against the rounded square
    // near r = sqrt(2) (proof 31).
    ok23(ratio.mul_add(ratio, -2.0) / (2.0 * ratio.mul_add(ratio, -1.0)))
}

/// Shear modulus from S-wave speed, `mu = rho vs^2`, Pa.
pub fn shear_modulus_from_vs23(density_kg_m3: f64, vs_m_s: f64) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) || !positive23(vs_m_s, 1.0e6) {
        return None;
    }
    ok23(density_kg_m3 * vs_m_s * vs_m_s)
}

/// Bulk modulus from wave speeds,
/// `K = rho (vp^2 - 4/3 vs^2)`, Pa.
pub fn bulk_modulus_from_wave_speeds23(
    density_kg_m3: f64,
    vp_m_s: f64,
    vs_m_s: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) || !positive23(vp_m_s, 1.0e6) || !positive23(vs_m_s, 1.0e6)
    {
        return None;
    }
    // Speeds scaled by a power of two (exact) so the
    // squares never land subnormal, and 3 vp^2 - 4 vs^2
    // summed as an exact expansion with compensation:
    // the plain difference cancels near vp = 2 vs/sqrt(3)
    // and the formed squares lose their grid error to
    // the density at tiny speeds (proof 31).
    let (_, exponent) = decompose23(vp_m_s.max(vs_m_s));
    let scale = 2.0_f64.powi(-exponent);
    let vp = vp_m_s * scale;
    let vs = vs_m_s * scale;
    let (vp_sq, vp_residual) = two_prod23(vp, vp);
    let (vs_sq, vs_residual) = two_prod23(vs, vs);
    let tripled = 3.0 * vp_sq;
    let components = [
        tripled,
        3.0_f64.mul_add(vp_sq, -tripled),
        3.0 * vp_residual,
        -4.0 * vs_sq,
        -4.0 * vs_residual,
    ];
    let mut sum = 0.0;
    let mut compensation = 0.0;
    for component in components {
        let next = sum + component;
        if sum.abs() >= component.abs() {
            compensation += (sum - next) + component;
        } else {
            compensation += (component - next) + sum;
        }
        sum = next;
    }
    let difference = (sum + compensation) / 3.0;
    if difference < 0.0 {
        return None;
    }
    ok23(scaled_prod_div_exp23(
        &[density_kg_m3, difference],
        &[],
        2 * exponent,
    ))
}

/// Young's modulus `E = 2 mu (1 + nu)`, Pa.
pub fn youngs_modulus23(shear_modulus_pa: f64, poisson_ratio: f64) -> Option<f64> {
    if !nonnegative23(shear_modulus_pa, 1.0e15) || !finite_in23(poisson_ratio, -0.9, 0.5) {
        return None;
    }
    ok23(2.0 * shear_modulus_pa * (1.0 + poisson_ratio))
}

/// Rayleigh-wave speed approximation
/// `vs (0.862 + 1.14 nu) / (1 + nu)`, m/s.
pub fn rayleigh_wave_speed23(vs_m_s: f64, poisson_ratio: f64) -> Option<f64> {
    if !positive23(vs_m_s, 1.0e6) || !finite_in23(poisson_ratio, -0.9, 0.499) {
        return None;
    }
    // fma: the numerator cancels near nu = -0.862/1.14
    // (proof 31).
    let factor = 1.14_f64.mul_add(poisson_ratio, 0.862) / (1.0 + poisson_ratio);
    if factor <= 0.0 {
        // Strongly auxetic nu drives the approximation
        // negative; refuse rather than report it.
        return None;
    }
    ok23(vs_m_s * factor)
}

/// Gutenberg-Richter annual rate of events at or above a
/// magnitude, `10^(a - b M)`.
pub fn gutenberg_richter_rate23(a_value: f64, b_value: f64, magnitude: f64) -> Option<f64> {
    if !finite_in23(a_value, -100.0, 100.0)
        || !finite_in23(b_value, -10.0, 10.0)
        || !finite_in23(magnitude, -10.0, 15.0)
    {
        return None;
    }
    // fma: the formed product b*M rounded on the grid at
    // magnitude about 139 before the subtraction
    // (proof 33).
    ok23(10.0_f64.powf((-b_value).mul_add(magnitude, a_value)))
}

/// Mean return period (years) for events at or above a
/// magnitude under Gutenberg-Richter.
pub fn gutenberg_richter_return_period23(
    a_value: f64,
    b_value: f64,
    magnitude: f64,
) -> Option<f64> {
    let rate = gutenberg_richter_rate23(a_value, b_value, magnitude)?;
    if rate <= 0.0 {
        return None;
    }
    ok23(1.0 / rate)
}

/// Probability of at least one event in `years` at a
/// Poisson annual rate, `1 - exp(-lambda T)`.
pub fn poisson_event_probability23(annual_rate: f64, years: f64) -> Option<f64> {
    if !nonnegative23(annual_rate, 1.0e12) || !nonnegative23(years, 1.0e12) {
        return None;
    }
    ok23(-(-annual_rate * years).exp_m1())
}

/// Omori aftershock rate `K / (t + c)^p` at time `t` after
/// the mainshock (same time unit as `c`).
pub fn omori_rate23(k: f64, c: f64, p: f64, elapsed: f64) -> Option<f64> {
    if !nonnegative23(k, 1.0e15)
        || !positive23(c, 1.0e12)
        || !finite_in23(p, -10.0, 10.0)
        || !nonnegative23(elapsed, 1.0e12)
    {
        return None;
    }
    if k == 0.0 {
        return Some(0.0);
    }
    // Scaled power: (t + c)^p lands deep subnormal
    // although the equally tiny K makes the rate tame
    // (proof 30), and the log-domain form cancelled
    // ln K against p ln(t + c) at magnitude about 690
    // (proof 33).
    let (mantissa, exponent) = scaled_pow23(elapsed + c, -p);
    ok23(scaled_prod_div_exp23(&[k, mantissa], &[], exponent))
}

/// Cumulative Omori aftershocks from 0 to `t`:
/// `K/(1-p) ((t+c)^(1-p) - c^(1-p))`, or `K ln((t+c)/c)`
/// when `p = 1`.
pub fn omori_cumulative23(k: f64, c: f64, p: f64, elapsed: f64) -> Option<f64> {
    if !nonnegative23(k, 1.0e15)
        || !positive23(c, 1.0e12)
        || !finite_in23(p, -10.0, 10.0)
        || !nonnegative23(elapsed, 1.0e12)
    {
        return None;
    }
    if k == 0.0 {
        return Some(0.0);
    }
    // K ((t+c)^q - c^q) / q with q = 1 - p, factored by
    // the larger power so the expm1 factor stays in
    // [0, 1] and the power itself is formed scaled:
    // c^q under/overflowed and expm1(q ln((t+c)/c))
    // overflowed although the cumulative count is tame
    // (proof 31). The log ratio is ln1p(t/c) in
    // double-double when t <= c: forming elapsed + c
    // first rounded a tiny elapsed against a huge c
    // back to c and read a false zero count (proof 34).
    let q = 1.0 - p;
    let log_ratio = if elapsed <= c {
        ln1p_dd23(dd_div23((elapsed, 0.0), (c, 0.0)))
    } else {
        log_ratio_dd23(elapsed + c, c)
    };
    if q == 0.0 {
        // K ln(1 + t/c) as K (t/c) (ln1p(x)/x) scaled, so
        // a tiny t/c underflowing the formed log ratio
        // still counts when K/c restores range.
        if log_ratio.0 <= 1.0 {
            let x = elapsed / c;
            let ratio = if x == 0.0 {
                1.0
            } else {
                (log_ratio.0 + log_ratio.1) / x
            };
            return ok23(scaled_prod_div23(&[k, elapsed, ratio], &[c]));
        }
        return ok23(k * (log_ratio.0 + log_ratio.1));
    }
    if log_ratio.0 <= 1.0 {
        // K c^(q-1) t (ln(1+t/c) / (t/c))
        // (expm1(q ln(1+t/c)) / (q ln(1+t/c))): both
        // brackets tend to 1 as t/c -> 0, so a tiny
        // elapsed counts through the scaled c^(q-1) power
        // instead of vanishing in the formed sum.
        let y = dd_mul23((q, 0.0), log_ratio);
        let x = elapsed / c;
        let log_bracket = if x == 0.0 {
            1.0
        } else {
            (log_ratio.0 + log_ratio.1) / x
        };
        let ratio = log_bracket
            * if y.0 == 0.0 {
                1.0
            } else {
                expm1_dd23(y) / (y.0 + y.1)
            };
        let (mantissa, exponent) = scaled_pow23(c, q - 1.0);
        return ok23(scaled_prod_div_exp23(
            &[k, elapsed, ratio, mantissa],
            &[],
            exponent,
        ));
    }
    let y = dd_mul23((q, 0.0), log_ratio);
    if q > 0.0 {
        let (mantissa, exponent) = scaled_pow23(elapsed + c, q);
        ok23(scaled_prod_div_exp23(
            &[k, -expm1_dd23(dd_neg23(y)), mantissa],
            &[q],
            exponent,
        ))
    } else {
        let (mantissa, exponent) = scaled_pow23(c, q);
        ok23(scaled_prod_div_exp23(
            &[k, expm1_dd23(y) / q, mantissa],
            &[],
            exponent,
        ))
    }
}

/// Seismic moment from moment magnitude,
/// `M0 = 10^(1.5 Mw + 9.1)` N m.
pub fn seismic_moment23(moment_magnitude: f64) -> Option<f64> {
    if !finite_in23(moment_magnitude, -10.0, 15.0) {
        return None;
    }
    ok23(10.0_f64.powf(1.5_f64.mul_add(moment_magnitude, 9.1)))
}

/// Moment magnitude from seismic moment,
/// `Mw = (2/3) (log10 M0 - 9.1)`.
pub fn moment_magnitude23(seismic_moment_n_m: f64) -> Option<f64> {
    if !positive23(seismic_moment_n_m, 1.0e35) {
        return None;
    }
    // Double-double log10: the formed log10 rounded on
    // the grid at 9.1, so a moment just above 10^9.1
    // read magnitude exactly 0 (proof 33).
    let magnitude = dd_mul23(
        dd_div23((2.0, 0.0), (3.0, 0.0)),
        dd_sub23(log10_dd23(seismic_moment_n_m), (9.1, 0.0)),
    );
    ok23(magnitude.0 + magnitude.1)
}

/// Radiated seismic energy from magnitude,
/// `log10 E = 1.5 M + 4.8` (joules, Gutenberg-Richter).
pub fn seismic_energy23(magnitude: f64) -> Option<f64> {
    if !finite_in23(magnitude, -10.0, 15.0) {
        return None;
    }
    ok23(10.0_f64.powf(1.5_f64.mul_add(magnitude, 4.8)))
}

/// Circular-crack stress drop `7 M0 / (16 r^3)`, Pa.
pub fn stress_drop23(seismic_moment_n_m: f64, rupture_radius_m: f64) -> Option<f64> {
    if !positive23(seismic_moment_n_m, 1.0e35) || !positive23(rupture_radius_m, 1.0e9) {
        return None;
    }
    // Sequential: r^3 underflows for a tiny radius.
    ok23(7.0 * seismic_moment_n_m / 16.0 / rupture_radius_m / rupture_radius_m / rupture_radius_m)
}

/// Brune corner frequency
/// `0.49 vs (stress_drop / M0)^(1/3)`, Hz.
pub fn brune_corner_freq23(
    vs_m_s: f64,
    stress_drop_pa: f64,
    seismic_moment_n_m: f64,
) -> Option<f64> {
    if !positive23(vs_m_s, 1.0e6)
        || !positive23(stress_drop_pa, 1.0e15)
        || !positive23(seismic_moment_n_m, 1.0e35)
    {
        return None;
    }
    // Scaled: 0.49 * vs * cbrt(stress_drop) underflows
    // although dividing by the equally tiny cbrt(M0)
    // restores range (proof 31).
    ok23(scaled_prod_div23(
        &[0.49, vs_m_s, stress_drop_pa.cbrt()],
        &[seismic_moment_n_m.cbrt()],
    ))
}

/// Rupture duration estimate `length / (0.8 vs)`, seconds,
/// for a rupture propagating at 80% of the S-wave speed.
pub fn rupture_duration23(rupture_length_m: f64, vs_m_s: f64) -> Option<f64> {
    if !nonnegative23(rupture_length_m, 1.0e9) || !positive23(vs_m_s, 1.0e6) {
        return None;
    }
    ok23(rupture_length_m / (0.8 * vs_m_s))
}

/// Shallow-water (tsunami) wave speed `sqrt(g h)`, m/s.
pub fn tsunami_speed23(depth_m: f64) -> Option<f64> {
    if !nonnegative23(depth_m, 1.0e6) {
        return None;
    }
    // Root split: g * h lands deep subnormal although
    // its root is normal (proof 31).
    ok23(STANDARD_GRAVITY23.sqrt() * depth_m.sqrt())
}

/// Tsunami travel time over a distance at uniform depth.
pub fn tsunami_travel_time23(distance_m: f64, depth_m: f64) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e9) {
        return None;
    }
    let speed = tsunami_speed23(depth_m)?;
    if speed <= 0.0 {
        return None;
    }
    ok23(distance_m / speed)
}

/// Green's-law shoaling: amplitude ratio between depths
/// `h1` (offshore) and `h2` (inshore), `(h1/h2)^(1/4)`.
pub fn shoaling_amplitude_ratio23(depth_offshore_m: f64, depth_inshore_m: f64) -> Option<f64> {
    if !positive23(depth_offshore_m, 1.0e6) || !positive23(depth_inshore_m, 1.0e6) {
        return None;
    }
    // Fourth root split: the depth ratio overflows for
    // a tiny inshore depth.
    ok23(depth_offshore_m.sqrt().sqrt() / depth_inshore_m.sqrt().sqrt())
}

/// Deep-water wave phase speed `sqrt(g lambda / (2 pi))`.
pub fn deep_water_phase_speed23(wavelength_m: f64) -> Option<f64> {
    if !positive23(wavelength_m, 1.0e9) {
        return None;
    }
    ok23((STANDARD_GRAVITY23 * wavelength_m / (2.0 * std::f64::consts::PI)).sqrt())
}

/// Deep-water wave period `sqrt(2 pi lambda / g)`, seconds.
pub fn deep_water_period23(wavelength_m: f64) -> Option<f64> {
    if !positive23(wavelength_m, 1.0e9) {
        return None;
    }
    ok23((2.0 * std::f64::consts::PI * wavelength_m / STANDARD_GRAVITY23).sqrt())
}

/// Solve the linear dispersion relation
/// `omega^2 = g k tanh(k h)` for wavenumber `k` (rad/m)
/// given period and depth, by bounded bisection.
pub fn ocean_wavenumber23(period_secs: f64, depth_m: f64) -> Option<f64> {
    ok23(exp_dd23(ocean_ln_wavenumber23(period_secs, depth_m)?))
}

/// Natural log of the ocean wavenumber, by the bisection
/// in [`ocean_wavenumber23`]. Phase and group speeds are
/// formed from the log directly: at an extreme period
/// the wavenumber itself overflows although the speeds
/// are representable (proof 32).
fn ocean_ln_wavenumber23(period_secs: f64, depth_m: f64) -> Option<(f64, f64)> {
    if !positive23(period_secs, 1.0e9) || !positive23(depth_m, 1.0e6) {
        return None;
    }
    // Bisect on ln k: the formed omega^2 overflowed for
    // a tiny period although the deep-water wavenumber
    // omega^2/g is representable (proof 31). The deep
    // bound omega^2/g and the shallow bound
    // omega/sqrt(g h) are both lower bounds for k
    // (tanh x <= min(1, x)), and twice the larger is an
    // upper bound, so ln k is bracketed within ln 2.
    // The bisection is double-double: ln k at about 738
    // rounded on its f64 grid and bounded the phase and
    // group speeds near 2e-13 relative (proof 33).
    let ln_omega = dd_sub23(ln_dd23(std::f64::consts::TAU), ln_dd23(period_secs));
    let ln_g = ln_dd23(STANDARD_GRAVITY23);
    let ln_depth = ln_dd23(depth_m);
    let deep = dd_sub23(dd_scale_pow2_23(ln_omega, 1), ln_g);
    let shallow = dd_sub23(ln_omega, dd_scale_pow2_23(dd_add23(ln_g, ln_depth), -1));
    let mut lo = if deep.0 >= shallow.0 { deep } else { shallow };
    let mut hi = dd_add23(lo, LN_2_DD23);
    let residual = |ln_k: (f64, f64)| {
        // ln(g k tanh(k h)) - 2 ln omega, with ln tanh
        // formed stably at both ends.
        let y = dd_add23(ln_k, ln_depth);
        let ln_tanh = if y.0 > 20.0 {
            (0.0, 0.0)
        } else if y.0 < -20.0 {
            y
        } else {
            ln_dd23(exp_dd23(y).tanh())
        };
        dd_sub23(
            dd_add23(dd_add23(ln_g, ln_k), ln_tanh),
            dd_scale_pow2_23(ln_omega, 1),
        )
    };
    for _ in 0..200 {
        let mid = dd_scale_pow2_23(dd_add23(lo, hi), -1);
        if dd_positive23(residual(mid)) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    Some(dd_scale_pow2_23(dd_add23(lo, hi), -1))
}

/// Ocean wavelength from period and depth via the solved
/// dispersion relation, metres.
pub fn ocean_wavelength23(period_secs: f64, depth_m: f64) -> Option<f64> {
    let ln_k = ocean_ln_wavenumber23(period_secs, depth_m)?;
    ok23(exp_dd23(dd_sub23(ln_dd23(std::f64::consts::TAU), ln_k)))
}

/// Ocean phase speed from period and depth, m/s.
pub fn ocean_phase_speed23(period_secs: f64, depth_m: f64) -> Option<f64> {
    // c = omega / k from the logs, not via the formed
    // wavelength or wavenumber (proof 32).
    let ln_k = ocean_ln_wavenumber23(period_secs, depth_m)?;
    let ln_omega = dd_sub23(ln_dd23(std::f64::consts::TAU), ln_dd23(period_secs));
    ok23(exp_dd23(dd_sub23(ln_omega, ln_k)))
}

/// Ocean group speed from period and depth:
/// `cg = (c/2) (1 + 2kh / sinh(2kh))`, m/s.
pub fn ocean_group_speed23(period_secs: f64, depth_m: f64) -> Option<f64> {
    let ln_k = ocean_ln_wavenumber23(period_secs, depth_m)?;
    let c = ocean_phase_speed23(period_secs, depth_m)?;
    // kh from the logs: k itself can overflow although
    // kh is simply deep-water large (proof 32).
    let ln_kh = dd_add23(ln_k, ln_dd23(depth_m));
    let factor = if ln_kh.0 > 20.0_f64.ln() {
        0.5
    } else {
        let kh = exp_dd23(ln_kh);
        0.5 * (1.0 + 2.0 * kh / (2.0 * kh).sinh())
    };
    ok23(c * factor)
}

/// Wave steepness `H / lambda`.
pub fn wave_steepness23(height_m: f64, wavelength_m: f64) -> Option<f64> {
    if !nonnegative23(height_m, 1.0e6) || !positive23(wavelength_m, 1.0e9) {
        return None;
    }
    ok23(height_m / wavelength_m)
}

/// Depth-limited breaker height ratio: breaking when
/// `H` reaches about `0.78 h`; returns that limiting `H`.
pub fn breaker_height_limit23(depth_m: f64) -> Option<f64> {
    if !nonnegative23(depth_m, 1.0e6) {
        return None;
    }
    ok23(0.78 * depth_m)
}

/// Mean wave energy density `rho g H^2 / 8`, J/m^2.
pub fn wave_energy_density23(density_kg_m3: f64, height_m: f64) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6) || !nonnegative23(height_m, 1.0e6) {
        return None;
    }
    ok23(density_kg_m3 * STANDARD_GRAVITY23 * height_m * height_m / 8.0)
}

/// Wave power per metre of crest, `E cg`, W/m.
pub fn wave_power_per_crest23(
    density_kg_m3: f64,
    height_m: f64,
    group_speed_m_s: f64,
) -> Option<f64> {
    if !positive23(density_kg_m3, 1.0e6)
        || !nonnegative23(height_m, 1.0e6)
        || !nonnegative23(group_speed_m_s, 1.0e6)
    {
        return None;
    }
    // Scaled directly: the formed energy density lands
    // subnormal although the group speed restores range
    // (proof 31). Same caps as the energy-density verb.
    ok23(scaled_prod_div23(
        &[
            density_kg_m3,
            STANDARD_GRAVITY23,
            height_m,
            height_m,
            group_speed_m_s,
        ],
        &[8.0],
    ))
}

/// Seiche (Merian) period of a closed basin,
/// `2 L / (n sqrt(g h))` for mode `n`, seconds.
pub fn seiche_period23(length_m: f64, depth_m: f64, mode: i64) -> Option<f64> {
    let n = count_in23(mode, 1, 10_000)? as f64;
    if !positive23(length_m, 1.0e9) {
        return None;
    }
    let speed = tsunami_speed23(depth_m)?;
    if speed <= 0.0 {
        return None;
    }
    ok23(2.0 * length_m / (n * speed))
}

/// Coriolis parameter `f = 2 Omega sin(latitude)`, 1/s.
pub fn coriolis_parameter23(latitude_deg: f64) -> Option<f64> {
    if !finite_in23(latitude_deg, -90.0, 90.0) {
        return None;
    }
    ok23(2.0 * EARTH_ROTATION_RAD_S23 * latitude_deg.to_radians().sin())
}

/// Inertial period `2 pi / |f|`, seconds; refuses the
/// equator where it diverges.
pub fn inertial_period23(latitude_deg: f64) -> Option<f64> {
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    ok23(2.0 * std::f64::consts::PI / f.abs())
}

/// Foucault pendulum precession period: one sidereal day
/// divided by `|sin(latitude)|`, seconds.
pub fn foucault_period23(latitude_deg: f64) -> Option<f64> {
    if !finite_in23(latitude_deg, -90.0, 90.0) {
        return None;
    }
    let s = latitude_deg.to_radians().sin().abs();
    if s == 0.0 {
        return None;
    }
    ok23(2.0 * std::f64::consts::PI / EARTH_ROTATION_RAD_S23 / s)
}

/// Foucault precession rate, degrees per hour
/// (about `15.041 sin(latitude)`, signed by hemisphere).
pub fn foucault_rate_deg_per_hour23(latitude_deg: f64) -> Option<f64> {
    if !finite_in23(latitude_deg, -90.0, 90.0) {
        return None;
    }
    if latitude_deg.abs() <= 1.0e-6 {
        // sin(latitude) is the radian angle itself here,
        // computed scaled: the formed radian angle lands
        // on the subnormal grid (proof 30).
        return ok23(scaled_prod_div23(
            &[
                EARTH_ROTATION_RAD_S23.to_degrees(),
                3_600.0,
                latitude_deg,
                std::f64::consts::PI,
            ],
            &[180.0],
        ));
    }
    ok23(EARTH_ROTATION_RAD_S23.to_degrees() * 3_600.0 * latitude_deg.to_radians().sin())
}

/// Beta-plane parameter `2 Omega cos(latitude) / R_earth`,
/// 1/(m s).
pub fn beta_parameter23(latitude_deg: f64) -> Option<f64> {
    if !finite_in23(latitude_deg, -90.0, 90.0) {
        return None;
    }
    // Near the pole cos(latitude) is sin of the small
    // co-latitude: the formed radian argument rounds on
    // a grid far coarser than the cosine itself
    // (proof 30).
    let cos_lat = if latitude_deg.abs() > 45.0 {
        let delta = 90.0 - latitude_deg.abs();
        if delta <= 1.0e-6 {
            scaled_prod_div23(&[delta, std::f64::consts::PI], &[180.0])
        } else {
            delta.to_radians().sin()
        }
    } else {
        latitude_deg.to_radians().cos()
    };
    ok23(2.0 * EARTH_ROTATION_RAD_S23 * cos_lat / EARTH_RADIUS23)
}

/// Rossby deformation radius `c / |f|` for a gravity-wave
/// speed `c` (e.g. `sqrt(g h)` barotropic, `N H` internal).
pub fn rossby_deformation_radius23(wave_speed_m_s: f64, latitude_deg: f64) -> Option<f64> {
    if !positive23(wave_speed_m_s, 1.0e6) {
        return None;
    }
    if latitude_deg == 0.0 {
        return None;
    }
    if latitude_deg.abs() <= 1.0e-6 {
        // Direct scaled form: the formed Coriolis
        // parameter lives on the subnormal grid at a
        // subnormal latitude and the composite inherited
        // its grid error (proof 30). Same refusals.
        return ok23(scaled_prod_div23(
            &[wave_speed_m_s, 180.0],
            &[
                2.0,
                EARTH_ROTATION_RAD_S23,
                latitude_deg.abs(),
                std::f64::consts::PI,
            ],
        ));
    }
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    ok23(wave_speed_m_s / f.abs())
}

/// Long Rossby-wave phase speed `-beta / (k^2 + 1/Ld^2)`,
/// m/s (westward, hence negative in the northern
/// hemisphere); pass `deformation_radius_m` as `f64::INFINITY`
/// is refused — use a very large finite value instead.
pub fn rossby_wave_phase_speed23(
    latitude_deg: f64,
    zonal_wavenumber_per_m: f64,
    deformation_radius_m: f64,
) -> Option<f64> {
    if !nonnegative23(zonal_wavenumber_per_m, 1.0) || !positive23(deformation_radius_m, 1.0e12) {
        return None;
    }
    let beta = beta_parameter23(latitude_deg)?;
    let denom = zonal_wavenumber_per_m * zonal_wavenumber_per_m
        + 1.0 / (deformation_radius_m * deformation_radius_m);
    ok23(-beta / denom)
}

/// Ekman layer depth `sqrt(2 nu / |f|)`, metres.
pub fn ekman_depth23(eddy_viscosity_m2_s: f64, latitude_deg: f64) -> Option<f64> {
    if !nonnegative23(eddy_viscosity_m2_s, 1.0e9) {
        return None;
    }
    if latitude_deg == 0.0 {
        return None;
    }
    if latitude_deg.abs() <= 1.0e-6 {
        // Direct root-split form at a subnormal latitude,
        // as in rossby_deformation_radius23 (proof 30):
        // depth = sqrt(180 nu / (Omega |lat| pi)).
        return ok23(
            eddy_viscosity_m2_s.sqrt() * 180.0_f64.sqrt()
                / EARTH_ROTATION_RAD_S23.sqrt()
                / latitude_deg.abs().sqrt()
                / std::f64::consts::PI.sqrt(),
        );
    }
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    // Root split: 2 nu / |f| lands subnormal although
    // its root is normal (proof 31).
    ok23(2.0_f64.sqrt() * eddy_viscosity_m2_s.sqrt() / f.abs().sqrt())
}

/// Ekman volume transport per unit width
/// `tau / (rho |f|)`, m^2/s.
pub fn ekman_transport23(
    wind_stress_pa: f64,
    density_kg_m3: f64,
    latitude_deg: f64,
) -> Option<f64> {
    if !nonnegative23(wind_stress_pa, 1.0e6) || !positive23(density_kg_m3, 1.0e6) {
        return None;
    }
    if latitude_deg == 0.0 {
        return None;
    }
    if latitude_deg.abs() <= 1.0e-6 {
        // Direct scaled form at a subnormal latitude, as
        // in rossby_deformation_radius23 (proof 30).
        return ok23(scaled_prod_div23(
            &[wind_stress_pa, 180.0],
            &[
                density_kg_m3,
                2.0,
                EARTH_ROTATION_RAD_S23,
                latitude_deg.abs(),
                std::f64::consts::PI,
            ],
        ));
    }
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    // Scaled: rho * |f| lands deep subnormal although
    // the equally tiny stress makes the quotient tame
    // (proof 31).
    ok23(scaled_prod_div23(
        &[wind_stress_pa],
        &[density_kg_m3, f.abs()],
    ))
}

/// Geostrophic wind speed from a pressure gradient,
/// `(1/(rho |f|)) dp/dx`, m/s.
pub fn geostrophic_wind23(
    pressure_gradient_pa_m: f64,
    density_kg_m3: f64,
    latitude_deg: f64,
) -> Option<f64> {
    if !finite_in23(pressure_gradient_pa_m, -1.0e6, 1.0e6) || !positive23(density_kg_m3, 1.0e6) {
        return None;
    }
    if latitude_deg == 0.0 {
        return None;
    }
    if latitude_deg.abs() <= 1.0e-6 {
        // Direct scaled form at a subnormal latitude, as
        // in rossby_deformation_radius23 (proof 30).
        return ok23(scaled_prod_div23(
            &[pressure_gradient_pa_m.abs(), 180.0],
            &[
                density_kg_m3,
                2.0,
                EARTH_ROTATION_RAD_S23,
                latitude_deg.abs(),
                std::f64::consts::PI,
            ],
        ));
    }
    let f = coriolis_parameter23(latitude_deg)?;
    if f == 0.0 {
        return None;
    }
    // Scaled, as in ekman_transport23 (proof 31).
    ok23(scaled_prod_div23(
        &[pressure_gradient_pa_m.abs()],
        &[density_kg_m3, f.abs()],
    ))
}

/// Brunt-Vaisala frequency
/// `N = sqrt((g/theta) dtheta/dz)`, rad/s; refuses a
/// convectively unstable (negative) gradient.
pub fn brunt_vaisala_freq23(potential_temperature_k: f64, dtheta_dz_k_m: f64) -> Option<f64> {
    if !positive23(potential_temperature_k, 1.0e6) || !nonnegative23(dtheta_dz_k_m, 1.0e6) {
        return None;
    }
    // Root split: (g/theta) * dtheta/dz under/overflowed
    // although its root is tame (proof 31).
    ok23(STANDARD_GRAVITY23.sqrt() * dtheta_dz_k_m.sqrt() / potential_temperature_k.sqrt())
}

/// Brunt-Vaisala period `2 pi / N`, seconds.
pub fn brunt_vaisala_period23(potential_temperature_k: f64, dtheta_dz_k_m: f64) -> Option<f64> {
    let n = brunt_vaisala_freq23(potential_temperature_k, dtheta_dz_k_m)?;
    if n <= 0.0 {
        return None;
    }
    ok23(2.0 * std::f64::consts::PI / n)
}

/// Dry adiabatic lapse rate `g / cp`, K/m.
pub fn dry_adiabatic_lapse_rate23(cp_j_kg_k: f64) -> Option<f64> {
    if !positive23(cp_j_kg_k, 1.0e6) {
        return None;
    }
    ok23(STANDARD_GRAVITY23 / cp_j_kg_k)
}

/// Potential temperature `T (p0/p)^(R/cp)`, kelvin.
pub fn potential_temperature23(
    temperature_k: f64,
    pressure_pa: f64,
    reference_pressure_pa: f64,
    gas_constant_j_kg_k: f64,
    cp_j_kg_k: f64,
) -> Option<f64> {
    if !positive23(temperature_k, 1.0e6)
        || !positive23(pressure_pa, 1.0e12)
        || !positive23(reference_pressure_pa, 1.0e12)
        || !positive23(gas_constant_j_kg_k, 1.0e6)
        || !positive23(cp_j_kg_k, 1.0e6)
    {
        return None;
    }
    // Log domain: p0/p over/underflows and R/cp overflows
    // although ln(theta/T) is tame, and the formed ratio
    // lands deep subnormal with its grid error amplified
    // by the power (proof 30; proof 16 for the 0 K
    // filter).
    let log_ratio = log_ratio_dd23(reference_pressure_pa, pressure_pa);
    if log_ratio.0 == 0.0 && log_ratio.1 == 0.0 {
        return Some(temperature_k);
    }
    // ln_factor = (R/cp) ln(p0/p) as a scaled
    // double-double quotient: the formed log ratio at
    // about 744 rounded on its f64 grid, and R/cp itself
    // overflows for a tiny cp although a tiny log ratio
    // keeps the factor tame (proof 33).
    let ln_factor = dd_add23(
        dd_prod_div23(&[gas_constant_j_kg_k, log_ratio.0], &[cp_j_kg_k]),
        dd_prod_div23(&[gas_constant_j_kg_k, log_ratio.1], &[cp_j_kg_k]),
    );
    if !ln_factor.0.is_finite() {
        // |ln_factor| past f64 range: theta overflows or
        // underflows to a filtered zero either way.
        return None;
    }
    // Scaled exponential: exp(ln_factor) overflows (or
    // lands subnormal) although the temperature brings
    // theta back into range (proof 32).
    ok23(scaled_exp_dd23(&[temperature_k], &[], ln_factor)).filter(|theta| *theta > 0.0)
}

/// Atmospheric scale height `R_specific T / g`, metres.
pub fn scale_height23(gas_constant_j_kg_k: f64, temperature_k: f64) -> Option<f64> {
    if !positive23(gas_constant_j_kg_k, 1.0e6) || !positive23(temperature_k, 1.0e6) {
        return None;
    }
    ok23(gas_constant_j_kg_k * temperature_k / STANDARD_GRAVITY23)
}

/// Richardson number `(N / (dU/dz))^2`; values above about
/// 0.25 suppress Kelvin-Helmholtz instability.
pub fn richardson_number23(brunt_vaisala_rad_s: f64, wind_shear_per_s: f64) -> Option<f64> {
    if !nonnegative23(brunt_vaisala_rad_s, 1.0e6) || !positive23(wind_shear_per_s, 1.0e6) {
        return None;
    }
    ok23((brunt_vaisala_rad_s / wind_shear_per_s).powi(2))
}

/// Terzaghi time factor `Tv = cv t / H_dr^2`.
pub fn consolidation_time_factor23(
    coeff_consolidation_m2_s: f64,
    elapsed_secs: f64,
    drainage_path_m: f64,
) -> Option<f64> {
    if !nonnegative23(coeff_consolidation_m2_s, 1.0e9)
        || !nonnegative23(elapsed_secs, 1.0e15)
        || !positive23(drainage_path_m, 1.0e6)
    {
        return None;
    }
    // Scaled: cv * t and H^2 both underflow although
    // their ratio is tame (proof 31).
    ok23(scaled_prod_div23(
        &[coeff_consolidation_m2_s, elapsed_secs],
        &[drainage_path_m, drainage_path_m],
    ))
}

/// Average degree of consolidation from the time factor,
/// early-time `sqrt(4 Tv/pi)` and late-time first-term
/// series, blended at their crossing.
pub fn degree_of_consolidation23(time_factor: f64) -> Option<f64> {
    if !nonnegative23(time_factor, 1.0e12) {
        return None;
    }
    // Root split: 4 Tv / pi lands deep subnormal
    // although its root is normal (proof 31).
    let early = (4.0 / std::f64::consts::PI).sqrt() * time_factor.sqrt();
    let late = 1.0
        - (8.0 / (std::f64::consts::PI * std::f64::consts::PI))
            * (-std::f64::consts::PI * std::f64::consts::PI * time_factor / 4.0).exp();
    ok23(early.min(late).clamp(0.0, 1.0))
}

/// Time to a target degree of consolidation (0.5 -> Tv
/// about 0.197, 0.9 -> about 0.848), by bounded bisection
/// on [`degree_of_consolidation23`].
pub fn consolidation_time23(
    coeff_consolidation_m2_s: f64,
    drainage_path_m: f64,
    target_degree: f64,
) -> Option<f64> {
    if !positive23(coeff_consolidation_m2_s, 1.0e9)
        || !positive23(drainage_path_m, 1.0e6)
        || !positive23(target_degree, 1.0)
        || target_degree >= 1.0
    {
        return None;
    }
    // Analytic inverse of the degree blend instead of
    // bisection: the [0, 10] bracket cannot resolve a
    // time factor below about 1e-59, so a tiny target
    // degree read back a bracket-floor time (proof 30).
    // The early and late forms cross at degree about
    // 0.5208; below it the early form is the minimum,
    // above it the late form is.
    if target_degree <= 0.520_809_375_209_84 {
        // Tv = pi * target^2 / 4, scaled with the target
        // squared expanded so it never underflows before
        // the drainage path restores range.
        ok23(scaled_prod_div23(
            &[
                std::f64::consts::PI,
                target_degree,
                target_degree,
                drainage_path_m,
                drainage_path_m,
            ],
            &[4.0, coeff_consolidation_m2_s],
        ))
    } else {
        let tv = -(4.0 / (std::f64::consts::PI * std::f64::consts::PI))
            * ((1.0 - target_degree) * std::f64::consts::PI * std::f64::consts::PI / 8.0).ln();
        ok23(scaled_prod_div23(
            &[tv, drainage_path_m, drainage_path_m],
            &[coeff_consolidation_m2_s],
        ))
    }
}

/// Darcy specific discharge `q = K i`, m/s.
pub fn darcy_flux23(hydraulic_conductivity_m_s: f64, gradient: f64) -> Option<f64> {
    if !nonnegative23(hydraulic_conductivity_m_s, 1.0e9) || !finite_in23(gradient, -1.0e6, 1.0e6) {
        return None;
    }
    ok23(hydraulic_conductivity_m_s * gradient)
}

/// Groundwater seepage (pore) velocity `K i / n_e`, m/s.
pub fn seepage_velocity23(
    hydraulic_conductivity_m_s: f64,
    gradient: f64,
    effective_porosity: f64,
) -> Option<f64> {
    if !nonnegative23(hydraulic_conductivity_m_s, 1.0e9)
        || !finite_in23(gradient, -1.0e6, 1.0e6)
        || !positive23(effective_porosity, 1.0)
    {
        return None;
    }
    // Scaled directly: the formed Darcy flux lands deep
    // subnormal although the tiny porosity restores
    // range (proof 31). Same caps as the flux verb.
    ok23(scaled_prod_div23(
        &[hydraulic_conductivity_m_s, gradient],
        &[effective_porosity],
    ))
}

/// Groundwater travel time over a distance at the seepage
/// velocity, seconds.
pub fn groundwater_travel_time23(
    distance_m: f64,
    hydraulic_conductivity_m_s: f64,
    gradient: f64,
    effective_porosity: f64,
) -> Option<f64> {
    if !nonnegative23(distance_m, 1.0e9)
        || !nonnegative23(hydraulic_conductivity_m_s, 1.0e9)
        || !finite_in23(gradient, -1.0e6, 1.0e6)
        || !positive23(effective_porosity, 1.0)
    {
        return None;
    }
    if hydraulic_conductivity_m_s == 0.0 || gradient <= 0.0 {
        return None;
    }
    // Scaled directly: the formed seepage velocity lands
    // deep subnormal although distance/velocity is tame
    // (proof 31). Same caps and refusals as the seepage
    // verb (a non-positive velocity refuses).
    ok23(scaled_prod_div23(
        &[distance_m, effective_porosity],
        &[hydraulic_conductivity_m_s, gradient],
    ))
}

/// Aquifer transmissivity `T = K b`, m^2/s.
pub fn transmissivity23(hydraulic_conductivity_m_s: f64, thickness_m: f64) -> Option<f64> {
    if !nonnegative23(hydraulic_conductivity_m_s, 1.0e9) || !nonnegative23(thickness_m, 1.0e6) {
        return None;
    }
    ok23(hydraulic_conductivity_m_s * thickness_m)
}

/// Shields parameter
/// `theta = tau / ((rho_s - rho) g d)` for sediment motion.
pub fn shields_parameter23(
    bed_shear_pa: f64,
    sediment_density_kg_m3: f64,
    fluid_density_kg_m3: f64,
    grain_diameter_m: f64,
) -> Option<f64> {
    if !nonnegative23(bed_shear_pa, 1.0e12)
        || !positive23(sediment_density_kg_m3, 1.0e7)
        || !positive23(fluid_density_kg_m3, 1.0e6)
        || sediment_density_kg_m3 <= fluid_density_kg_m3
        || !positive23(grain_diameter_m, 1.0e6)
    {
        return None;
    }
    // Scaled: the formed denominator lands deep
    // subnormal although the equally tiny shear makes
    // theta tame (proof 31).
    ok23(scaled_prod_div23(
        &[bed_shear_pa],
        &[
            sediment_density_kg_m3 - fluid_density_kg_m3,
            STANDARD_GRAVITY23,
            grain_diameter_m,
        ],
    ))
}

/// Rouse number `w_s / (kappa u_*)` for suspended sediment
/// (kappa about 0.41).
pub fn rouse_number23(
    settling_velocity_m_s: f64,
    shear_velocity_m_s: f64,
    von_karman: f64,
) -> Option<f64> {
    if !nonnegative23(settling_velocity_m_s, 1.0e6)
        || !positive23(shear_velocity_m_s, 1.0e6)
        || !positive23(von_karman, 10.0)
    {
        return None;
    }
    // Scaled: kappa * u* lands deep subnormal although
    // the equally tiny settling velocity makes the
    // ratio tame (proof 31).
    ok23(scaled_prod_div23(
        &[settling_velocity_m_s],
        &[von_karman, shear_velocity_m_s],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(actual: f64, expected: f64, tol: f64) {
        assert!(
            (actual - expected).abs() <= tol,
            "expected {expected} +/- {tol}, got {actual}"
        );
    }

    #[test]
    fn hydraulics_basics() {
        close(
            reynolds_number23(2.0, 0.1, 1000.0, 0.001).unwrap(),
            200_000.0,
            1.0,
        );
        assert_eq!(flow_regime23(200_000.0), Some(FlowRegime23::Turbulent));
        assert_eq!(flow_regime23(1_000.0), Some(FlowRegime23::Laminar));
        assert_eq!(flow_regime23(3_000.0), Some(FlowRegime23::Transitional));
        // D=0.1 m pipe at Q=area*1 m/s: 10 m transit is 10 s.
        close(
            pipe_transit_time23(10.0, pipe_area23(0.1).unwrap(), 0.1).unwrap(),
            10.0,
            1e-9,
        );
        close(residence_time23(100.0, 0.5).unwrap(), 200.0, 1e-12);
        close(torricelli_velocity23(5.0).unwrap(), 9.903, 0.001);
        // Tank A=1, orifice 0.01, Cd=1, h0=1: full drain ~45.15 s,
        // and at half that time the head is a quarter (sqrt law).
        let drain = tank_drain_time23(1.0, 0.01, 1.0, 1.0, 0.0).unwrap();
        close(drain, 45.16, 0.01);
        close(
            tank_head_after23(1.0, 0.01, 1.0, 1.0, drain / 2.0).unwrap(),
            0.25,
            1e-9,
        );
        close(
            tank_head_after23(1.0, 0.01, 1.0, 1.0, drain * 2.0).unwrap(),
            0.0,
            1e-12,
        );
        close(fill_time23(10.0, 3.0, 1.0, true).unwrap(), 5.0, 1e-12);
        assert_eq!(fill_time23(10.0, 1.0, 3.0, true), None);
        close(pump_power23(1000.0, 0.1, 10.0, 0.8).unwrap(), 12_258.3, 0.1);
        close(pitot_velocity23(500.0, 1000.0).unwrap(), 1.0, 1e-12);
        close(
            venturi_flow23(1.0, 0.01, 0.005, 3750.0, 1000.0).unwrap(),
            0.01581,
            1e-5,
        );
    }

    #[test]
    fn friction_and_open_channel() {
        close(
            darcy_head_loss23(0.02, 100.0, 0.1, 2.0).unwrap(),
            4.079,
            0.001,
        );
        close(friction_factor_laminar23(1000.0).unwrap(), 0.064, 1e-12);
        // Smooth pipe at Re=1e5: all three correlations near 0.018.
        for f in [
            friction_factor_haaland23(1.0e5, 0.0).unwrap(),
            friction_factor_swamee_jain23(1.0e5, 0.0).unwrap(),
            friction_factor_colebrook23(1.0e5, 0.0).unwrap(),
        ] {
            close(f, 0.018, 0.0005);
        }
        // Rough pipe has a higher factor than smooth at same Re.
        assert!(
            friction_factor_colebrook23(1.0e5, 0.01).unwrap()
                > friction_factor_colebrook23(1.0e5, 0.0).unwrap()
        );
        // Hagen-Poiseuille round trip.
        let q = hagen_poiseuille_flow23(0.01, 1000.0, 0.001, 10.0).unwrap();
        close(
            hagen_poiseuille_pressure_drop23(0.01, q, 0.001, 10.0).unwrap(),
            1000.0,
            1e-6,
        );
        close(pipe_wall_shear23(1000.0, 0.1, 10.0).unwrap(), 2.5, 1e-12);
        close(manning_velocity23(0.013, 1.0, 0.001).unwrap(), 2.433, 0.001);
        close(critical_depth_rect23(1.0).unwrap(), 0.467, 0.001);
        close(froude_number23(3.0, 1.0).unwrap(), 0.958, 0.001);
        close(rect_weir_flow23(1.84, 2.0, 0.5).unwrap(), 1.301, 0.001);
        close(
            v_notch_weir_flow23(0.58, 90.0, 0.2).unwrap(),
            0.02451,
            0.0001,
        );
    }

    #[test]
    fn water_hammer_and_misc_fluids() {
        // Steel pipe: rigid-column speed 1483 m/s reduced to ~1191.
        let a = water_hammer_wave_speed23(2.2e9, 1000.0, 0.5, 2.0e11, 0.01).unwrap();
        close(a, 1191.0, 2.0);
        close(
            joukowsky_pressure_rise23(1000.0, 1200.0, 1.0).unwrap(),
            1.2e6,
            1.0,
        );
        close(joukowsky_head_rise23(1200.0, 1.0).unwrap(), 122.37, 0.01);
        close(pipe_period23(1200.0, 1200.0).unwrap(), 2.0, 1e-12);
        assert_eq!(valve_closure_is_rapid23(1.0, 1200.0, 1200.0), Some(true));
        assert_eq!(valve_closure_is_rapid23(5.0, 1200.0, 1200.0), Some(false));
        close(vortex_shedding_freq23(0.2, 10.0, 0.1).unwrap(), 20.0, 1e-12);
        close(
            capillary_rise23(0.0728, 0.0, 1000.0, 0.001).unwrap(),
            0.01485,
            0.0001,
        );
        assert!(capillary_rise23(0.0728, 120.0, 1000.0, 0.001).unwrap() < 0.0);
        close(
            terminal_velocity_sphere23(0.01, 2500.0, 1000.0, 0.44).unwrap(),
            0.668,
            0.001,
        );
    }

    #[test]
    fn diffusion_and_sedimentation() {
        close(
            diffusion_rms_displacement23(1e-9, 100.0, 1).unwrap(),
            4.472e-4,
            1e-7,
        );
        close(
            diffusion_rms_displacement23(1e-9, 100.0, 3).unwrap(),
            7.746e-4,
            1e-7,
        );
        close(diffusion_time23(1e-3, 1e-9).unwrap(), 500.0, 1e-9);
        // 1 nm particle in water at 300 K: D ~ 2.2e-10 m^2/s.
        let d = stokes_einstein_diffusivity23(300.0, 0.001, 1e-9).unwrap();
        close(d, 2.197e-10, 1e-12);
        close(hydrodynamic_radius23(d, 300.0, 0.001).unwrap(), 1e-9, 1e-21);
        close(membrane_lag_time23(1e-4, 1e-10).unwrap(), 16.667, 0.001);
        close(osmotic_pressure23(100.0, 300.0).unwrap(), 249_434.0, 10.0);
        close(
            stokes_settling_velocity23(1e-5, 2000.0, 1000.0, 0.001).unwrap(),
            2.179e-4,
            1e-7,
        );
        // Buoyant particle rises (negative velocity).
        assert!(stokes_settling_velocity23(1e-5, 500.0, 1000.0, 0.001).unwrap() < 0.0);
        close(centrifuge_rcf23(10.0, 10_000.0).unwrap(), 11_180.0, 1.0);
        close(centrifuge_rpm23(11_180.0, 10.0).unwrap(), 10_000.0, 1.0);
        let omega = angular_velocity_from_rpm23(10_000.0).unwrap();
        close(
            pelleting_time23(70.0, omega, 0.05, 0.10).unwrap(),
            90_257.0,
            100.0,
        );
    }

    #[test]
    fn chromatography_and_kinetic_theory() {
        close(retention_factor23(600.0, 60.0).unwrap(), 9.0, 1e-12);
        close(retention_time23(60.0, 9.0).unwrap(), 600.0, 1e-12);
        close(
            plate_number_half_height23(600.0, 10.0).unwrap(),
            19_944.0,
            1.0,
        );
        close(resolution23(600.0, 660.0, 20.0, 20.0).unwrap(), 3.0, 1e-12);
        let rs = resolution_from_plates23(10_000.0, 1.1, 9.0).unwrap();
        close(rs, 2.045, 0.001);
        close(plates_required23(rs, 1.1, 9.0).unwrap(), 10_000.0, 1.0);
        close(
            van_deemter_optimum_velocity23(0.01, 0.01).unwrap(),
            1.0,
            1e-12,
        );
        close(van_deemter_min_h23(0.0, 0.01, 0.01).unwrap(), 0.02, 1e-12);
        close(van_deemter_h23(0.0, 0.01, 0.01, 1.0).unwrap(), 0.02, 1e-12);
        // N2 at 300 K: rms speed ~517 m/s, mean ~476 m/s.
        close(rms_molecular_speed23(300.0, 0.028).unwrap(), 517.0, 1.0);
        close(mean_molecular_speed23(300.0, 0.028).unwrap(), 476.0, 1.0);
        close(graham_effusion_ratio23(0.002, 0.032).unwrap(), 4.0, 1e-12);
        close(
            mean_free_path23(300.0, 3.7e-10, 101_325.0).unwrap(),
            6.7e-8,
            0.2e-8,
        );
    }

    #[test]
    fn reaction_orders() {
        close(zero_order_half_life23(10.0, 0.5).unwrap(), 10.0, 1e-12);
        close(zero_order_conc23(10.0, 0.5, 30.0).unwrap(), 0.0, 1e-12);
        close(first_order_half_life23(0.1).unwrap(), 6.931, 0.001);
        close(
            first_order_conc23(10.0, 0.1, 6.931_471_8).unwrap(),
            5.0,
            1e-6,
        );
        close(second_order_half_life23(2.0, 0.5).unwrap(), 1.0, 1e-12);
        // nth-order reduces to the special cases.
        close(
            nth_order_conc23(2.0, 0.5, 2.0, 3.0).unwrap(),
            second_order_conc23(2.0, 0.5, 3.0).unwrap(),
            1e-12,
        );
        close(nth_order_conc23(10.0, 0.5, 0.0, 4.0).unwrap(), 8.0, 1e-12);
        close(nth_order_half_life23(1.0, 1.0, 3.0).unwrap(), 1.5, 1e-12);
        close(
            first_order_k_from_two_points23(10.0, 5.0, 6.931_471_8).unwrap(),
            0.1,
            1e-9,
        );
        close(
            second_order_time_to_fraction23(2.0, 0.5, 0.25).unwrap(),
            3.0,
            1e-12,
        );
    }

    #[test]
    fn consecutive_reversible_parallel() {
        // k1=1, k2=2: B peaks at ln2 with B = A0/4.
        close(consecutive_b_peak_time23(1.0, 2.0).unwrap(), 0.6931, 0.0001);
        close(
            consecutive_b_peak_conc23(100.0, 1.0, 2.0).unwrap(),
            25.0,
            1e-9,
        );
        let chain = consecutive_chain23(100.0, 1.0, 2.0, 0.693_147_2).unwrap();
        close(chain.a + chain.b + chain.c, 100.0, 1e-9);
        // Equal rates: B peaks at 1/k with B = A0/e.
        close(
            consecutive_b_peak_conc23(100.0, 1.0, 1.0).unwrap(),
            36.788,
            0.001,
        );
        close(
            reversible_equilibrium_fraction_b23(3.0, 1.0).unwrap(),
            0.75,
            1e-12,
        );
        close(
            reversible_b_conc23(100.0, 3.0, 1.0, 100.0).unwrap(),
            75.0,
            1e-9,
        );
        close(
            parallel_branching_fraction23(&[1.0, 3.0], 1).unwrap(),
            0.75,
            1e-12,
        );
        assert_eq!(parallel_branching_fraction23(&[1.0, 3.0], i64::MIN), None);
        assert_eq!(parallel_branching_fraction23(&[], 0), None);
    }

    #[test]
    fn enzyme_kinetics() {
        close(michaelis_menten_rate23(10.0, 2.0, 2.0).unwrap(), 5.0, 1e-12);
        let t = michaelis_menten_time23(10.0, 2.0, 10.0, 5.0).unwrap();
        close(t, 0.6386, 0.0001);
        close(
            michaelis_menten_substrate_after23(10.0, 2.0, 10.0, t).unwrap(),
            5.0,
            1e-9,
        );
        close(
            competitive_apparent_km23(2.0, 1.0, 1.0).unwrap(),
            4.0,
            1e-12,
        );
        close(
            noncompetitive_apparent_vmax23(10.0, 1.0, 1.0).unwrap(),
            5.0,
            1e-12,
        );
        assert_eq!(
            uncompetitive_apparent23(10.0, 2.0, 1.0, 1.0),
            Some((5.0, 1.0))
        );
        close(cheng_prusoff_ki23(10.0, 2.0, 2.0).unwrap(), 5.0, 1e-12);
        close(hill_response23(10.0, 10.0, 2.0, 10.0).unwrap(), 5.0, 1e-12);
        close(hill_coefficient23(0.1, 1.0, 0.9, 9.0).unwrap(), 2.0, 1e-12);
        // Lineweaver-Burk recovers Vmax=10, Km=2 from exact points.
        let pts = [(1.0, 10.0 / 3.0), (2.0, 5.0), (4.0, 40.0 / 6.0)];
        let (vmax, km) = lineweaver_burk23(&pts).unwrap();
        close(vmax, 10.0, 1e-9);
        close(km, 2.0, 1e-9);
        // Eyring prefactor at 300 K is kT/h ~ 6.25e12 /s.
        close(eyring_rate23(300.0, 0.0).unwrap(), 6.25e12, 0.01e12);
        close(
            eyring_delta_g23(300.0, eyring_rate23(300.0, 50_000.0).unwrap()).unwrap(),
            50_000.0,
            1.0,
        );
    }

    #[test]
    fn equilibrium_and_spectroscopy() {
        close(equilibrium_constant23(0.0, 300.0).unwrap(), 1.0, 1e-12);
        close(
            delta_g_from_equilibrium23(10.0, 300.0).unwrap(),
            -5_743.0,
            1.0,
        );
        // Exothermic reaction: K falls as T rises.
        assert!(vant_hoff_k23(10.0, -50_000.0, 300.0, 350.0).unwrap() < 10.0);
        assert!(vant_hoff_k23(10.0, 50_000.0, 300.0, 350.0).unwrap() > 10.0);
        close(transmittance_from_absorbance23(2.0).unwrap(), 0.01, 1e-12);
        close(absorbance_from_transmittance23(0.01).unwrap(), 2.0, 1e-12);
        close(
            acid_deprotonated_fraction23(4.76, 4.76).unwrap(),
            0.5,
            1e-12,
        );
        close(henderson_hasselbalch_ph23(4.76, 10.0).unwrap(), 5.76, 1e-12);
    }

    #[test]
    fn population_growth() {
        close(doubling_time23(0.1).unwrap(), 6.931, 0.001);
        close(rate_from_doubling_time23(6.931_471_8).unwrap(), 0.1, 1e-9);
        close(cagr23(100.0, 200.0, 10.0).unwrap(), 0.07177, 0.0001);
        let t_inf = logistic_inflection_time23(1000.0, 10.0, 0.5).unwrap();
        close(t_inf, 9.190, 0.001);
        close(
            logistic_population23(1000.0, 10.0, 0.5, t_inf).unwrap(),
            500.0,
            1e-9,
        );
        close(
            logistic_max_growth_rate23(1000.0, 0.5).unwrap(),
            125.0,
            1e-12,
        );
        close(
            gompertz_inflection_time23(std::f64::consts::E, 1.0).unwrap(),
            1.0,
            1e-12,
        );
        close(
            gompertz_population23(1000.0, std::f64::consts::E, 1.0, 1.0).unwrap(),
            1000.0 / std::f64::consts::E,
            1e-9,
        );
        close(lotka_volterra_period23(1.1, 0.5).unwrap(), 8.47, 0.01);
        assert_eq!(
            lotka_volterra_equilibrium23(1.1, 0.02, 0.5, 0.01),
            Some((50.0, 55.0))
        );
        close(euler_lotka_rate23(2.0, 25.0).unwrap(), 0.02773, 0.0001);
    }

    #[test]
    fn epidemic_models() {
        close(herd_immunity_threshold23(4.0).unwrap(), 0.75, 1e-12);
        close(
            critical_vaccination_coverage23(4.0, 0.9).unwrap(),
            0.8333,
            0.0001,
        );
        close(sir_final_size23(2.0).unwrap(), 0.7968, 0.0001);
        close(sir_final_size23(3.0).unwrap(), 0.9405, 0.0001);
        assert_eq!(sir_final_size23(0.9), Some(0.0));
        close(sir_peak_prevalence23(2.0).unwrap(), 0.1534, 0.0001);
        close(epidemic_doubling_time23(2.0, 5.0).unwrap(), 5.0, 1e-12);
        close(r_from_doubling_time23(5.0, 5.0).unwrap(), 2.0, 1e-12);
        // SIR integration agrees with the analytic final size/peak.
        let sir = simulate_sir23(0.3, 0.1, 0.001, 300.0, 30_000).unwrap();
        close(sir.final_attack_rate, 0.9405, 0.001);
        close(sir.peak_infected_fraction, 0.3005, 0.002);
        // SEIR with a latent period peaks later and lower.
        let seir = simulate_seir23(0.3, 0.2, 0.1, 0.001, 300.0, 30_000).unwrap();
        assert!(seir.peak_time > sir.peak_time);
        assert!(seir.peak_infected_fraction < sir.peak_infected_fraction);
        close(seir.final_attack_rate, 0.9405, 0.002);
        assert_eq!(simulate_sir23(0.3, 0.1, 0.001, 300.0, i64::MIN), None);
        assert_eq!(
            simulate_sir23(0.3, 0.1, 0.001, 300.0, MAX_SIM_STEPS23 + 1),
            None
        );
    }

    #[test]
    fn branching_mortality_genetics() {
        // Poisson offspring root of q = exp(2(q-1)), not 1/R.
        close(
            branching_extinction_probability23(2.0).unwrap(),
            0.203_187_87,
            1e-8,
        );
        assert_eq!(branching_extinction_probability23(0.8), Some(1.0));
        close(branching_expected_total23(0.5).unwrap(), 2.0, 1e-12);
        close(branching_generation_size23(2.0, 10).unwrap(), 1024.0, 1e-9);
        assert_eq!(branching_generation_size23(2.0, i64::MIN), None);
        close(
            life_expectancy_from_survival23(&[1.0, 0.9, 0.7, 0.0], 10.0).unwrap(),
            21.0,
            1e-12,
        );
        close(drift_variance23(0.5, 100.0).unwrap(), 0.00125, 1e-12);
        close(
            heterozygosity_half_life_generations23(100.0).unwrap(),
            138.3,
            0.1,
        );
        close(selection_sweep_time23(0.01, 0.99, 0.1).unwrap(), 91.9, 0.1);
        close(
            selection_allele_frequency23(0.01, 0.1, 91.902).unwrap(),
            0.99,
            0.001,
        );
        let (aa, ab, bb) = hardy_weinberg23(0.6).unwrap();
        close(aa, 0.36, 1e-12);
        close(ab, 0.48, 1e-12);
        close(bb, 0.16, 1e-12);
        close(coalescent_pair_tmrca23(1000.0).unwrap(), 2000.0, 1e-9);
        close(
            coalescent_total_branch_length23(1000.0, 3).unwrap(),
            6000.0,
            1e-9,
        );
        assert_eq!(coalescent_total_branch_length23(1000.0, i64::MIN), None);
        close(
            mutation_selection_balance_recessive23(1e-6, 0.01).unwrap(),
            0.01,
            1e-12,
        );
    }

    #[test]
    fn black_holes_and_gravitational_waves() {
        close(schwarzschild_radius23(SOLAR_MASS23).unwrap(), 2953.0, 2.0);
        close(
            isco_radius23(SOLAR_MASS23).unwrap(),
            3.0 * schwarzschild_radius23(SOLAR_MASS23).unwrap(),
            1.0,
        );
        // 10 solar masses: ISCO orbital frequency ~220 Hz.
        close(
            isco_orbital_freq23(10.0 * SOLAR_MASS23).unwrap(),
            220.0,
            3.0,
        );
        close(
            hawking_temperature23(SOLAR_MASS23).unwrap(),
            6.17e-8,
            0.05e-8,
        );
        let t_evap = hawking_evaporation_time23(SOLAR_MASS23).unwrap();
        assert!(t_evap / JULIAN_YEAR_SECS23 > 1.0e66);
        close(
            hawking_mass_after23(SOLAR_MASS23, t_evap / 2.0).unwrap(),
            SOLAR_MASS23 * 0.7937,
            SOLAR_MASS23 * 0.001,
        );
        // Equal 30+30 solar masses: chirp mass 26.1 solar.
        let mc = chirp_mass23(30.0 * SOLAR_MASS23, 30.0 * SOLAR_MASS23).unwrap();
        close(mc / SOLAR_MASS23, 26.12, 0.01);
        close(symmetric_mass_ratio23(30.0, 30.0).unwrap(), 0.25, 1e-12);
        // From 30 Hz the merger is a few tenths of a second away,
        // and the inverse function round-trips.
        let t_merge = gw_time_to_merger_from_freq23(mc, 30.0).unwrap();
        assert!(t_merge > 0.1 && t_merge < 0.4, "t_merge={t_merge}");
        close(gw_freq_before_merger23(mc, t_merge).unwrap(), 30.0, 1e-9);
        // Peters separation formula agrees with the chirp formula.
        let sep = gw_separation_from_freq23(60.0 * SOLAR_MASS23, 30.0).unwrap();
        let t_peters =
            gw_inspiral_time_from_separation23(30.0 * SOLAR_MASS23, 30.0 * SOLAR_MASS23, sep)
                .unwrap();
        close(t_peters, t_merge, t_merge * 0.001);
        // Strain at 400 Mpc, 100 Hz is of order 1e-21.
        let h = gw_strain_amplitude23(mc, 100.0, 400.0 * 3.085_677_581e22).unwrap();
        assert!(h > 1.0e-22 && h < 1.0e-20, "h={h}");
    }

    #[test]
    fn accretion_and_collapse_timescales() {
        close(
            eddington_luminosity23(SOLAR_MASS23).unwrap(),
            1.26e31,
            0.02e31,
        );
        // Salpeter time at eta=0.1 is about 50 Myr.
        close(
            salpeter_time23(0.1).unwrap() / JULIAN_YEAR_SECS23 / 1.0e6,
            50.0,
            2.0,
        );
        // Free-fall at Earth's mean density is about 15 minutes.
        close(free_fall_time23(5514.0).unwrap(), 894.0, 5.0);
        // Solar Kelvin-Helmholtz time is about 31 Myr.
        let t_kh = kelvin_helmholtz_time23(SOLAR_MASS23, 6.957e8, 3.828e26).unwrap();
        close(t_kh / JULIAN_YEAR_SECS23 / 1.0e6, 31.0, 1.0);
        // Earth's Hill radius is about 1.5 million km.
        close(
            hill_radius23(1.496e11, 5.972e24, SOLAR_MASS23).unwrap(),
            1.496e9,
            0.01e9,
        );
        let ratio = roche_limit_fluid23(6.371e6, 5514.0, 3344.0).unwrap()
            / roche_limit_rigid23(6.371e6, 5514.0, 3344.0).unwrap();
        close(ratio, 2.44 / 1.26, 1e-12);
        // Plasma frequency at n=1e12/m^3 is about 9 MHz.
        close(plasma_frequency23(1.0e12).unwrap(), 8.98e6, 0.05e6);
        close(alfven_speed23(1.0e-9, 1.0e-21).unwrap(), 28_210.0, 100.0);
        // Synchrotron cooling: gamma=1000 in 1 nT takes ~10^16 s.
        let t_sync = synchrotron_cooling_time23(1000.0, 1.0e-9).unwrap();
        assert!(t_sync > 1.0e15 && t_sync < 1.0e17, "t_sync={t_sync}");
    }

    #[test]
    fn seismology() {
        let dt = sp_interval23(100_000.0, 6000.0, 3500.0).unwrap();
        close(dt, 11.90, 0.01);
        close(
            distance_from_sp_interval23(dt, 6000.0, 3500.0).unwrap(),
            100_000.0,
            1.0,
        );
        close(vp_vs_ratio_from_poisson23(0.25).unwrap(), 1.732, 0.001);
        close(poisson_from_vp_vs_ratio23(1.732_050_8).unwrap(), 0.25, 1e-6);
        close(
            shear_modulus_from_vs23(2700.0, 3500.0).unwrap(),
            3.3075e10,
            1e7,
        );
        close(
            bulk_modulus_from_wave_speeds23(2700.0, 6000.0, 3500.0).unwrap(),
            5.31e10,
            1e8,
        );
        close(rayleigh_wave_speed23(3500.0, 0.25).unwrap(), 3212.0, 2.0);
        close(gutenberg_richter_rate23(5.0, 1.0, 6.0).unwrap(), 0.1, 1e-12);
        close(
            gutenberg_richter_return_period23(5.0, 1.0, 6.0).unwrap(),
            10.0,
            1e-9,
        );
        close(
            poisson_event_probability23(0.1, 10.0).unwrap(),
            0.6321,
            0.0001,
        );
        close(
            omori_cumulative23(10.0, 0.1, 1.0, 0.9).unwrap(),
            23.026,
            0.001,
        );
        close(
            moment_magnitude23(seismic_moment23(7.0).unwrap()).unwrap(),
            7.0,
            1e-12,
        );
        close(seismic_moment23(7.0).unwrap(), 3.98e19, 0.02e19);
        close(stress_drop23(1.0e19, 10_000.0).unwrap(), 4.375e6, 1e3);
    }

    #[test]
    fn ocean_and_atmosphere_waves() {
        close(tsunami_speed23(4000.0).unwrap(), 198.1, 0.1);
        close(tsunami_travel_time23(1.0e6, 4000.0).unwrap(), 5048.0, 2.0);
        close(
            shoaling_amplitude_ratio23(4000.0, 10.0).unwrap(),
            4.472,
            0.001,
        );
        close(deep_water_period23(100.0).unwrap(), 8.0, 0.05);
        close(deep_water_phase_speed23(100.0).unwrap(), 12.49, 0.01);
        // Dispersion solve: deep water 10 s period -> ~156 m;
        // in 10 m depth the wavelength is shorter and group
        // speed approaches phase speed.
        close(ocean_wavelength23(10.0, 4000.0).unwrap(), 156.0, 1.0);
        let shallow_lambda = ocean_wavelength23(10.0, 10.0).unwrap();
        assert!(shallow_lambda > 80.0 && shallow_lambda < 120.0);
        let c = ocean_phase_speed23(10.0, 10.0).unwrap();
        let cg = ocean_group_speed23(10.0, 10.0).unwrap();
        assert!(cg < c && cg > 0.5 * c);
        // The solved wavenumber satisfies the dispersion relation.
        let k = ocean_wavenumber23(10.0, 10.0).unwrap();
        let omega2 = STANDARD_GRAVITY23 * k * (k * 10.0).tanh();
        close(omega2, (2.0 * std::f64::consts::PI / 10.0).powi(2), 1e-9);
        close(seiche_period23(10_000.0, 10.0, 1).unwrap(), 2019.0, 2.0);
        assert_eq!(seiche_period23(10_000.0, 10.0, i64::MIN), None);
        close(coriolis_parameter23(45.0).unwrap(), 1.031e-4, 0.002e-4);
        close(inertial_period23(45.0).unwrap() / 3600.0, 16.93, 0.02);
        close(foucault_rate_deg_per_hour23(45.0).unwrap(), 10.64, 0.01);
        assert_eq!(inertial_period23(0.0), None);
        assert_eq!(foucault_period23(0.0), None);
        close(brunt_vaisala_period23(300.0, 0.003).unwrap(), 634.0, 2.0);
        close(
            potential_temperature23(280.0, 85_000.0, 101_325.0, 287.0, 1004.0).unwrap(),
            294.4,
            0.2,
        );
        close(scale_height23(287.0, 288.0).unwrap(), 8428.0, 5.0);
    }

    #[test]
    fn consolidation_and_groundwater() {
        close(degree_of_consolidation23(0.197).unwrap(), 0.5, 0.01);
        close(degree_of_consolidation23(0.848).unwrap(), 0.9, 0.01);
        // Time to 90% with cv=1e-7 m^2/s, H=1 m: Tv=0.848.
        close(
            consolidation_time23(1.0e-7, 1.0, 0.9).unwrap(),
            0.848e7,
            0.01e7,
        );
        close(
            seepage_velocity23(1.0e-4, 0.01, 0.25).unwrap(),
            4.0e-6,
            1e-12,
        );
        close(
            groundwater_travel_time23(100.0, 1.0e-4, 0.01, 0.25).unwrap(),
            2.5e7,
            1e3,
        );
        close(transmissivity23(1.0e-4, 10.0).unwrap(), 1.0e-3, 1e-12);
    }

    #[test]
    fn hostile_inputs_refused() {
        assert_eq!(reynolds_number23(f64::NAN, 0.1, 1000.0, 0.001), None);
        assert_eq!(torricelli_velocity23(-1.0), None);
        assert_eq!(torricelli_velocity23(f64::INFINITY), None);
        assert_eq!(diffusion_rms_displacement23(1e-9, 100.0, i64::MIN), None);
        assert_eq!(diffusion_rms_displacement23(1e-9, 100.0, 4), None);
        assert_eq!(michaelis_menten_rate23(10.0, 0.0, 1.0), None);
        assert_eq!(sir_final_size23(f64::NAN), None);
        assert_eq!(chirp_mass23(-1.0, 1.0), None);
        assert_eq!(gw_time_to_merger_from_freq23(1.0e30, 0.0), None);
        assert_eq!(ocean_wavenumber23(-10.0, 10.0), None);
        assert_eq!(coriolis_parameter23(91.0), None);
        assert_eq!(hill_response23(10.0, 1.0, 2.0, f64::NAN), None);
        let oversized = vec![0.5_f64; MAX_ITEMS23 + 1];
        assert_eq!(life_expectancy_from_survival23(&oversized, 1.0), None);
        assert_eq!(lineweaver_burk23(&[(1.0, 1.0)]), None);
        // Extreme-but-finite values refuse or stay finite, never panic.
        assert!(exponential_growth23(1.0, 1.0e6, 1.0e12).is_none());
        assert!(hawking_evaporation_time23(1.0e45).is_some());
    }
}
