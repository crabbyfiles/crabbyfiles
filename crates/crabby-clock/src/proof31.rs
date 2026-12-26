//! Proof/depth round 31: hostile and false-ready corpus
//! beyond rounds 1-30, from proof30's recorded candidates:
//! the remaining geophysical plain forms (wave-power
//! composite, tsunami sqrt form, shields/
//! rouse/seepage scaled forms, degree-of-consolidation
//! early sqrt, bulk-modulus cancellation), Hawking
//! mass-after fraction near 1, and Omori cumulative
//! `c^q` under/overflow, plus the adjacent plain forms
//! those candidates exposed in the astro and geophysical
//! sections (elastic-modulus and Rayleigh cancellation,
//! composite verbs routing through a subnormal-grid
//! intermediate although the composite is representable,
//! and an ocean-dispersion bisection whose formed
//! `omega^2` overflowed although the wavenumber is
//! representable). Checked and not seeded: Gutenberg-
//! Richter rate/return period and Poisson probability
//! (exponent/product rounding bounds the relative error
//! below 1e-13, and a subnormal rate's reciprocal
//! overflows), seismic moment/magnitude/energy (single
//! pow/log), stress drop (proof 30), Young's modulus,
//! scale height, Richardson number, Darcy flux,
//! transmissivity, breaker height, wave steepness and
//! seismic travel time (single correctly-rounded
//! operation, or a subnormal final result), Vp/Vs from
//! Poisson (no cancellation inside the caps), inertial
//! and Foucault periods at subnormal latitudes (a
//! subnormal-grid Coriolis parameter or sine there
//! makes the true period overflow), Rossby phase speed
//! (denominator sum of positives; a subnormal-grid
//! `1/Ld^2` makes the true speed underflow), Hawking
//! luminosity and evaporation time (a subnormal
//! intermediate there bounds the final magnitude),
//! Schwarzschild/photon/ISCO radii and ISCO frequency,
//! symmetric mass ratio, Salpeter time, recombination
//! time, plasma frequency and Alfven speed (root-split
//! or single-operation forms already accurate), and
//! chirp mass at a subnormal mass (powf error about
//! 1e-14 relative, inside tolerance), and shear modulus,
//! rupture duration, deep-water phase speed/period, and
//! Eddington accretion rate (their positive caps refuse
//! subnormal inputs, so the first formed product is at
//! worst shallow-subnormal with grid error below
//! tolerance, or a single correctly-rounded product).
//! Brune corner frequency, Hill/tidal radii, and Roche
//! limits were first checked in the restoring direction
//! only; the underflowing direction (a tiny cube-root
//! factor formed before the division that restores it)
//! is seeded below.
//!
//! Tests only; fixes live with the code. Each test was
//! seeded and reproduced failing before its fix (guards
//! that already passed are marked as such).

#[cfg(test)]
mod tests {
    fn close_rel(actual: f64, expected: f64, rel: f64) {
        assert!(
            actual.is_finite() && (actual - expected).abs() <= rel * expected.abs(),
            "expected {expected}, got {actual}"
        );
    }

    // ---- Elastic moduli / Rayleigh: cancellation in a
    // ---- formed square or numerator.

    #[test]
    fn proof31_poisson_from_vp_vs_cancellation() {
        use crate::leap23::poisson_from_vp_vs_ratio23;
        // r^2 - 2 cancelled against the rounded square
        // near r = sqrt(2); pre-fix error ~3.8e-8 relative.
        close_rel(
            poisson_from_vp_vs_ratio23(1.414_213_563_787_308_8).unwrap(),
            2.000_000_232_549_134_5e-9,
            1.0e-12,
        );
        // Guard: r = sqrt(3) is nu = 0.25.
        close_rel(
            poisson_from_vp_vs_ratio23(3.0_f64.sqrt()).unwrap(),
            0.25,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_bulk_modulus_cancellation_and_subnormal() {
        use crate::leap23::bulk_modulus_from_wave_speeds23;
        // vp^2 - 4/3 vs^2 cancelled near vp = 2 vs/sqrt(3);
        // pre-fix error ~3.8e-8 relative.
        close_rel(
            bulk_modulus_from_wave_speeds23(2_700.0, 3_464.101_618_601_857, 3_000.0).unwrap(),
            64.800_013_062_291_36,
            1.0e-12,
        );
        // The formed squares landed subnormal although the
        // density restores range; pre-fix error ~9.8e-11.
        close_rel(
            bulk_modulus_from_wave_speeds23(1.0e6, 1.234_567_89e-157, 1.0e-160).unwrap(),
            1.524_156_541_685_718_8e-308,
            1.0e-12,
        );
        // Guards: ordinary value, and vp too slow for a
        // positive bulk modulus still refuses.
        close_rel(
            bulk_modulus_from_wave_speeds23(2_700.0, 6_000.0, 3_000.0).unwrap(),
            6.48e10,
            1.0e-12,
        );
        assert_eq!(
            bulk_modulus_from_wave_speeds23(2_700.0, 3_000.0, 3_000.0),
            None
        );
    }

    #[test]
    fn proof31_rayleigh_wave_speed_cancellation() {
        use crate::leap23::rayleigh_wave_speed23;
        // 0.862 + 1.14 nu cancelled near nu = -0.862/1.14;
        // pre-fix error ~4.5e-8 relative.
        close_rel(
            rayleigh_wave_speed23(3_000.0, -0.756_140_350_121_052_6).unwrap(),
            1.060_446_120_162_155_8e-5,
            1.0e-12,
        );
        // Guard: nu = 0.25 gives the usual 0.9176 vs.
        close_rel(
            rayleigh_wave_speed23(3_000.0, 0.25).unwrap(),
            2_752.8,
            1.0e-12,
        );
    }

    // ---- Omori cumulative: c^q under/overflowed although
    // ---- the cumulative count is tame.

    #[test]
    fn proof31_omori_cumulative_scaled() {
        use crate::leap23::omori_cumulative23;
        // c^11 underflowed and expm1(11 ln((t+c)/c))
        // overflowed: inf * 0 read as a refusal although
        // the cumulative count is exactly K/11 * t^11 = 1.
        close_rel(
            omori_cumulative23(11.0, f64::MIN_POSITIVE, -10.0, 1.0).unwrap(),
            1.0,
            1.0e-12,
        );
        // c^-9 overflowed although the tiny K restores
        // range; pre-fix a refusal.
        close_rel(
            omori_cumulative23(1.0e-300, 1.0e-40, 10.0, 1.0).unwrap(),
            1.111_111_111_111_111_8e59,
            1.0e-12,
        );
        // Guard: ordinary parameters.
        close_rel(
            omori_cumulative23(10.0, 0.1, 1.1, 10.0).unwrap(),
            46.538_716_684_587_544,
            1.0e-12,
        );
        // Guard: zero elapsed and zero K are exactly zero.
        assert_eq!(omori_cumulative23(10.0, 0.1, 1.1, 0.0), Some(0.0));
        assert_eq!(omori_cumulative23(0.0, 0.1, 1.1, 10.0), Some(0.0));
    }

    // ---- Seismic / ocean plain forms.

    #[test]
    fn proof31_tsunami_speed_root_split() {
        use crate::leap23::{seiche_period23, tsunami_speed23, tsunami_travel_time23};
        // g * h landed deep subnormal although its root is
        // normal; pre-fix error ~3.7e-6 relative.
        close_rel(
            tsunami_speed23(1.234_567_89e-320).unwrap(),
            3.479_651_855_517_569e-160,
            1.0e-12,
        );
        // Guards: 4 km depth, travel time, seiche period.
        close_rel(
            tsunami_speed23(4_000.0).unwrap(),
            198.057_062_484_527_42,
            1.0e-12,
        );
        close_rel(
            tsunami_travel_time23(1.0e6, 4_000.0).unwrap(),
            5_049.049_942_756_38,
            1.0e-12,
        );
        close_rel(
            seiche_period23(10_000.0, 100.0, 1).unwrap(),
            638.659_913_562_117_4,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_ocean_wavenumber_log_bisection() {
        use crate::leap23::{
            ocean_group_speed23, ocean_phase_speed23, ocean_wavelength23, ocean_wavenumber23,
        };
        // omega^2 overflowed although the deep-water
        // wavenumber omega^2/g is representable; pre-fix
        // the whole family refused.
        close_rel(
            ocean_wavenumber23(2.0e-154, 1.0e6).unwrap(),
            1.006_419_562_346_913_5e308,
            1.0e-12,
        );
        close_rel(
            ocean_wavelength23(2.0e-154, 1.0e6).unwrap(),
            6.243_107_290_688_541e-308,
            1.0e-12,
        );
        close_rel(
            ocean_phase_speed23(2.0e-154, 1.0e6).unwrap(),
            3.121_553_645_344_270_7e-154,
            1.0e-12,
        );
        close_rel(
            ocean_group_speed23(2.0e-154, 1.0e6).unwrap(),
            1.560_776_822_672_135_4e-154,
            1.0e-12,
        );
        // Guards: ordinary period/depth and the caps.
        close_rel(
            ocean_wavenumber23(10.0, 100.0).unwrap(),
            0.040_282_317_099_992_766,
            1.0e-12,
        );
        close_rel(
            ocean_wavelength23(10.0, 100.0).unwrap(),
            155.978_745_998_718,
            1.0e-12,
        );
        close_rel(
            ocean_phase_speed23(10.0, 100.0).unwrap(),
            15.597_874_599_871_8,
            1.0e-12,
        );
        close_rel(
            ocean_group_speed23(10.0, 100.0).unwrap(),
            7.838_778_489_844_94,
            1.0e-12,
        );
        close_rel(
            ocean_wavenumber23(1.0e9, 1.0e6).unwrap(),
            2.006_409_292_590_386_6e-12,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_wave_power_scaled() {
        use crate::leap23::wave_power_per_crest23;
        // The formed energy density landed subnormal
        // although the group speed restores range; pre-fix
        // error ~1e-10 relative.
        close_rel(
            wave_power_per_crest23(1.0e6, 1.0e-160, 1.0e6).unwrap(),
            1.225_831_25e-308,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            wave_power_per_crest23(1_025.0, 2.0, 5.0).unwrap(),
            25_129.540_625,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_brunt_vaisala_root_split() {
        use crate::leap23::brunt_vaisala_freq23;
        // (g/theta) * dtheta/dz underflowed to a false
        // zero although its root is normal.
        close_rel(
            brunt_vaisala_freq23(1.0e6, 1.234_567_89e-320).unwrap(),
            3.479_651_855_517_569e-163,
            1.0e-12,
        );
        // g/theta overflowed although the equally tiny
        // gradient makes N = sqrt(g); pre-fix a refusal.
        close_rel(
            brunt_vaisala_freq23(f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            3.131_557_120_666_969_3,
            1.0e-12,
        );
        // Guard: ordinary values; zero gradient is zero.
        close_rel(
            brunt_vaisala_freq23(300.0, 0.01).unwrap(),
            0.018_080_053_465_997_64,
            1.0e-12,
        );
        assert_eq!(brunt_vaisala_freq23(300.0, 0.0), Some(0.0));
    }

    // ---- Consolidation / groundwater / sediment.

    #[test]
    fn proof31_consolidation_time_factor_scaled() {
        use crate::leap23::consolidation_time_factor23;
        // H^2 landed subnormal although cv * t / H^2 is
        // tame; pre-fix error ~1.1e-5 relative.
        close_rel(
            consolidation_time_factor23(5.0e-324, 1.0, 1.0e-160).unwrap(),
            4.940_656_458_412_465_5e-4,
            1.0e-12,
        );
        // cv * t underflowed and H^2 underflowed: 0/0 read
        // as a refusal although Tv is tame.
        close_rel(
            consolidation_time_factor23(1.234_567_89e-320, 1.0e-5, 1.0e-165).unwrap(),
            123_467.004_895_727_52,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            consolidation_time_factor23(1.0e-7, 86_400.0, 2.0).unwrap(),
            0.002_16,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_degree_of_consolidation_early_root_split() {
        use crate::leap23::degree_of_consolidation23;
        // 4 Tv / pi landed deep subnormal although its
        // root is normal; pre-fix error ~2.7e-5 relative.
        close_rel(
            degree_of_consolidation23(1.234_567_89e-320).unwrap(),
            1.253_806_496_646_313_4e-160,
            1.0e-12,
        );
        // Guards: Tv = 0.197 is about 50% consolidated,
        // and the blend still saturates at 1.
        close_rel(
            degree_of_consolidation23(0.197).unwrap(),
            0.500_827_505_547_396,
            1.0e-12,
        );
        assert_eq!(degree_of_consolidation23(1.0e12), Some(1.0));
        assert_eq!(degree_of_consolidation23(0.0), Some(0.0));
    }

    #[test]
    fn proof31_seepage_velocity_scaled() {
        use crate::leap23::seepage_velocity23;
        // The formed Darcy flux landed deep subnormal
        // although the tiny porosity restores range;
        // pre-fix error ~8.3e-5 relative.
        close_rel(
            seepage_velocity23(1.234_567_89e-314, 1.0e-6, 1.0e-20).unwrap(),
            1.234_567_890_015_553_2e-300,
            1.0e-12,
        );
        // Guard: ordinary values, signed gradient kept.
        close_rel(
            seepage_velocity23(1.0e-5, 0.01, 0.25).unwrap(),
            4.0e-7,
            1.0e-12,
        );
        close_rel(
            seepage_velocity23(1.0e-5, -0.01, 0.25).unwrap(),
            -4.0e-7,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_groundwater_travel_time_direct() {
        use crate::leap23::groundwater_travel_time23;
        // The formed seepage velocity landed deep
        // subnormal although distance/velocity is tame;
        // pre-fix error ~8.3e-5 relative.
        close_rel(
            groundwater_travel_time23(1.234_567_89e-320, 1.234_567_89e-314, 1.0e-6, 1.0).unwrap(),
            1.000_082_748_743_546_7,
            1.0e-12,
        );
        // Guards: ordinary values; zero or reversed
        // gradient still refuses.
        close_rel(
            groundwater_travel_time23(100.0, 1.0e-5, 0.01, 0.25).unwrap(),
            250_000_000.0,
            1.0e-12,
        );
        assert_eq!(groundwater_travel_time23(100.0, 1.0e-5, 0.0, 0.25), None);
        assert_eq!(groundwater_travel_time23(100.0, 1.0e-5, -0.01, 0.25), None);
    }

    #[test]
    fn proof31_shields_parameter_scaled() {
        use crate::leap23::shields_parameter23;
        // The formed denominator landed deep subnormal
        // although the equally tiny shear makes theta
        // tame; pre-fix error ~2e-6 relative.
        close_rel(
            shields_parameter23(1.18e-318, 2.345_678_91e-308, f64::MIN_POSITIVE, 1.0e-10).unwrap(),
            0.997_691_916_625_391_7,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            shields_parameter23(0.1, 2_650.0, 1_000.0, 0.001).unwrap(),
            0.006_180_098_260_472_293,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_rouse_number_scaled() {
        use crate::leap23::rouse_number23;
        // kappa * u* landed deep subnormal although the
        // equally tiny settling velocity makes the ratio
        // tame; pre-fix error ~2.3e-10 relative.
        close_rel(
            rouse_number23(8.962_962_96e-315, 3.0e-7, 2.987_654_32e-308).unwrap(),
            0.999_999_999_771_811_4,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            rouse_number23(0.01, 0.05, 0.41).unwrap(),
            0.487_804_878_048_780_5,
            1.0e-12,
        );
    }

    // ---- Ekman composites at ordinary latitudes (the
    // ---- small-latitude branches were proof 30).

    #[test]
    fn proof31_ekman_depth_root_split() {
        use crate::leap23::ekman_depth23;
        // 2 nu / |f| landed subnormal although its root
        // is normal; pre-fix error ~3.4e-9 relative.
        close_rel(
            ekman_depth23(1.234_567_89e-320, 45.0).unwrap(),
            1.547_412_761_255_569_8e-158,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            ekman_depth23(0.01, 45.0).unwrap(),
            13.926_138_741_256_466,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_ekman_transport_and_geostrophic_scaled() {
        use crate::leap23::{ekman_transport23, geostrophic_wind23};
        // rho * |f| landed deep subnormal although the
        // equally tiny stress/gradient makes the quotient
        // tame; pre-fix error ~4.1e-6 relative.
        close_rel(
            ekman_transport23(1.234_567_89e-318, 2.345_678_91e-308, 1.0e-5).unwrap(),
            2.067_687_618_200_774_3,
            1.0e-12,
        );
        close_rel(
            geostrophic_wind23(1.234_567_89e-318, 2.345_678_91e-308, 1.0e-5).unwrap(),
            2.067_687_618_200_774_3,
            1.0e-12,
        );
        // Guards: ordinary values.
        close_rel(
            ekman_transport23(0.1, 1_025.0, 45.0).unwrap(),
            0.946_035_806_052_313_4,
            1.0e-12,
        );
        close_rel(
            geostrophic_wind23(0.001, 1_025.0, 45.0).unwrap(),
            0.009_460_358_060_523_134,
            1.0e-12,
        );
    }

    // ---- Astro plain forms.

    #[test]
    fn proof31_hawking_mass_after_near_evaporation() {
        use crate::leap23::hawking_mass_after23;
        // Elapsed fraction 1 - 1e-9: the formed fraction
        // rounded on the grid near 1 and 1 - fraction
        // inherited that absolute error; pre-fix error
        // ~1.2e-8 relative in the remaining mass.
        close_rel(
            hawking_mass_after23(1.0e12, 8.411_477_896_444_502e19).unwrap(),
            1_000_000_015.667_042_7,
            1.0e-12,
        );
        // Guards: zero elapsed keeps the mass, elapsed
        // past the lifetime is fully evaporated.
        close_rel(hawking_mass_after23(1.0e12, 0.0).unwrap(), 1.0e12, 1.0e-12);
        assert_eq!(hawking_mass_after23(1.0e12, 1.0e30), Some(0.0));
    }

    #[test]
    fn proof31_bondi_accretion_rate_scaled() {
        use crate::leap23::bondi_accretion_rate23;
        // G * M landed deep subnormal although the
        // equally tiny sound speed makes GM/speed tame;
        // pre-fix error ~1.6e-5 relative.
        close_rel(
            bondi_accretion_rate23(2.345_678_91e-308, 1.0e-300, 2.345_678_91e-308, 0.0, 1.0)
                .unwrap(),
            2.386_452_245_198_97e-12,
            1.0e-12,
        );
        // Guard: ordinary values; zero density is zero.
        close_rel(
            bondi_accretion_rate23(1.989e30, 1.0e-20, 1.0e4, 0.0, 0.25).unwrap(),
            553_644_367.855_494_7,
            1.0e-12,
        );
        assert_eq!(
            bondi_accretion_rate23(1.989e30, 0.0, 1.0e4, 0.0, 0.25),
            Some(0.0)
        );
    }

    #[test]
    fn proof31_synchrotron_cooling_scaled() {
        use crate::leap23::synchrotron_cooling_time23;
        // The formed denominator underflowed although
        // B^2 restores range; pre-fix a refusal.
        close_rel(
            synchrotron_cooling_time23(2.345_678_91e-308, 1.0e12).unwrap(),
            3.298_831_019_154_121_6e284,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            synchrotron_cooling_time23(1.0e4, 1.0e-9).unwrap(),
            7.737_998_349_283_63e14,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_inverse_compton_cooling_scaled() {
        use crate::leap23::inverse_compton_cooling_time23;
        // The formed denominator underflowed although
        // the radiation density restores range; pre-fix
        // a refusal.
        close_rel(
            inverse_compton_cooling_time23(2.345_678_91e-308, 1.0e30).unwrap(),
            1.312_563_157_093_605_8e284,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            inverse_compton_cooling_time23(1.0e4, 1.0e-12).unwrap(),
            3.078_851_715_639_279_3e14,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_brune_corner_freq_scaled() {
        use crate::leap23::brune_corner_freq23;
        // 0.49 * vs * cbrt(stress_drop) underflowed although
        // dividing by the equally tiny cbrt(M0) restores
        // range; pre-fix a false zero.
        close_rel(
            brune_corner_freq23(1.0e-300, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            4.9e-301,
            1.0e-12,
        );
        // Guard: ordinary values.
        close_rel(
            brune_corner_freq23(3_500.0, 3.0e6, 1.0e18).unwrap(),
            0.247_345_801_307_720_54,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_hill_radius_scaled() {
        use crate::leap23::hill_radius23;
        // a * cbrt(body) underflowed although dividing by
        // the equally tiny cbrt(3 central) restores range;
        // pre-fix a false zero.
        close_rel(
            hill_radius23(1.0e-300, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            6.933_612_743_506_347e-301,
            1.0e-12,
        );
        // Guard: Earth-Sun Hill radius about 1.5e9 m.
        close_rel(
            hill_radius23(1.496e11, 5.972e24, 1.989e30).unwrap(),
            1_496_417_737.093_084_4,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_tidal_disruption_radius_scaled() {
        use crate::leap23::tidal_disruption_radius23;
        // R * cbrt(hole) underflowed although dividing by
        // the equally tiny cbrt(star) restores range;
        // pre-fix a false zero.
        close_rel(
            tidal_disruption_radius23(1.0e-300, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            1.0e-300,
            1.0e-12,
        );
        // Guard: solar-type star, 1e37 kg hole.
        close_rel(
            tidal_disruption_radius23(6.957e8, 1.989e30, 1.0e37).unwrap(),
            119_181_928_624.993_47,
            1.0e-12,
        );
    }

    #[test]
    fn proof31_roche_limits_scaled() {
        use crate::leap23::{roche_limit_fluid23, roche_limit_rigid23};
        // 1.26 * R * cbrt(rho_primary) underflowed although
        // dividing by the equally tiny cbrt(rho_satellite)
        // restores range; pre-fix false zeros.
        close_rel(
            roche_limit_rigid23(f64::MIN_POSITIVE, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            2.803_593_061_719_073_7e-308,
            1.0e-12,
        );
        close_rel(
            roche_limit_fluid23(f64::MIN_POSITIVE, f64::MIN_POSITIVE, f64::MIN_POSITIVE).unwrap(),
            5.429_180_214_757_571e-308,
            1.0e-12,
        );
        // Guards: Earth-like primary, lunar density.
        close_rel(
            roche_limit_rigid23(6.371e6, 5_500.0, 3_300.0).unwrap(),
            9_517_606.242_020_6,
            1.0e-12,
        );
        close_rel(
            roche_limit_fluid23(6.371e6, 5_500.0, 3_300.0).unwrap(),
            18_430_920.024_230_367,
            1.0e-12,
        );
    }
}
