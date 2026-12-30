//! Crabby Launcher core: the Crabby suite app registry plus
//! discovered system apps (`.desktop` files, Start Menu
//! entries), pinned / recent / frequent ordering, categories,
//! ranked search, shell-free launch plans, Start-menu style
//! preferences, and a semantic agent API with permissions and
//! audit.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! is a Start-menu window on the shared Crabby UI engine with
//! switchable Windows-style, Linux-style and Crabby layouts.
//!
//! The agent facade (`agent`) is sealed: read methods return
//! argv-free summaries, argument-carrying launches require a
//! single-use preview/commit so confirmation binds to the exact
//! plan, and nothing in the facade spawns a process or records
//! anything but planned-launch usage. Ranking (`ranking`) caps
//! every input it scans and refuses control/format-spoof match
//! tokens.
//!
//! Honest limits: binary `.lnk` shortcuts are parsed for their
//! target, but only plain local programs are launchable here
//! (documents, batch/installer and network targets, elevation
//! requests and advertised MSI shortcuts are shown with the
//! reason they are not spawned; malformed files are listed by
//! name only), URL shortcuts open through the OS handler rather
//! than a direct spawn, and the agent API is a library facade,
//! not a network endpoint.

// No forbid(unsafe_code): persist::euid uses one audited geteuid FFI.

pub mod agent;
pub mod discover;
pub mod launch;
pub mod lnk;
pub mod persist;
pub mod ranking;
pub use crabby_suite_ui::png;
pub mod registry;
pub mod start;

pub use agent::{
    ActionInfo, AgentApi, AgentPermissions, AppSummary, AuditEntry, HealthInfo, LaunchPreview,
    LAUNCH_PREVIEW_TTL_SECS, MAX_AGENT_APPS, MAX_AUDIT_DETAIL_CHARS, MAX_AUDIT_ENTRIES,
    MAX_EXTRA_ARGS, MAX_EXTRA_ARGS_TOTAL_CHARS, MAX_EXTRA_ARG_CHARS, MAX_LIST_RESULTS,
    MAX_PENDING_LAUNCHES, MAX_QUERY_CHARS, MAX_SEARCH_RESULTS, MAX_SECTION_RESULTS, MAX_UNIX_SECS,
};
pub use discover::{
    demo_discovered_fixtures, discover_desktop_apps, discover_desktop_in_dirs,
    discover_start_menu_apps, discover_start_menu_in_dirs, exec_argv, lnk_placeholder,
    parse_desktop_entry, parse_lnk_shortcut, parse_shortcut_fixture, parse_url_shortcut,
    split_windows_args, MAX_DISCOVERED_ENTRIES, MAX_DISCOVER_BYTES,
};
pub use launch::{
    execute, live_process_names, plan_for, program_basename, running_ids_from_process_names,
    LaunchOutcome, LaunchPlan, MAX_PLAN_ARGS, MAX_PLAN_ARG_CHARS,
};
pub use lnk::{parse_lnk, LnkShortcut, MAX_LNK_BYTES};
pub use persist::{
    clean_app_id, default_store_path, default_store_path_from, load_prefs, save_prefs,
    LauncherPrefs, StartStyle, MAX_ID_CHARS, MAX_PINS, MAX_STORE_BYTES, MAX_USAGE_ROWS,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use ranking::{
    acronym, frecency_boost, frecency_score, fuzzy_subsequence_score, within_one_edit,
    FRECENCY_HALF_LIFE_SECS, MAX_ACRONYM_CHARS, MAX_ACRONYM_SCAN_CHARS, MAX_EDIT_CHARS,
    MAX_FRECENCY_BOOST, MAX_FUZZY_SCORE, MAX_FUZZY_TEXT_CHARS, MAX_FUZZY_TOKEN_CHARS,
};
pub use registry::{
    known_suite_slugs, slugify, suite_entries, AppEntry, AppSource, Category, IconGlyph, Registry,
    Usage, DEFAULT_PINNED,
};
pub use start::{
    letter_index, power_menu, recommended, PinGroup, PowerMenuItem, RecentFile, RecommendedItem,
    RecommendedKind, StartFocus, StartLayout, StartSection,
};

/// Wall-clock Unix seconds. Saturates instead of wrapping or
/// silently returning the epoch: a pre-1970 clock yields a
/// negative value and a far-future clock `i64::MAX`, so callers
/// validating a supported range (the agent facade does) refuse
/// honestly rather than acting on a fabricated "now".
pub fn now_unix() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => i64::try_from(e.duration().as_secs())
            .map(|s| s.saturating_neg())
            .unwrap_or(i64::MIN),
    }
}

/// Canonical invisible/format spoof set (proof94, parity with
/// auth/widgets extended set): every Unicode format character
/// (Cf — Arabic/Hebrew/Syriac format controls, bidi controls,
/// zero-width characters, shorthand/musical/Egyptian format
/// controls, tag characters) plus the invisible fillers,
/// separators, variation selectors, unassigned specials and
/// noncharacters that render as nothing or a replacement.
/// Ordinary Unicode spaces (NBSP, U+2000..=U+200A, U+3000, …)
/// are deliberately *not* in the set: in a launcher they are
/// displayable word separators, and rejecting discovered names
/// that contain them would hide real apps; identity checks
/// that care split on whitespace instead. Every launcher
/// hand-list delegates here so a narrower list cannot split
/// identity/display.
pub(crate) fn is_format_spoof(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
        | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        | '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}'
        | '\u{0890}'..='\u{0891}' | '\u{08e2}'
        | '\u{110bd}' | '\u{110cd}' | '\u{13441}' | '\u{13442}')
}

#[cfg(test)]
mod proof94_tests {
    use super::*;
    const EXT: &[char] = &[
        '\u{180b}',
        '\u{180f}',
        '\u{2028}',
        '\u{2029}',
        '\u{115f}',
        '\u{1160}',
        '\u{2800}',
        '\u{3164}',
        '\u{ffa0}',
        '\u{1bca0}',
        '\u{1d173}',
        '\u{e0000}',
        '\u{e0002}',
        '\u{e0100}',
    ];
    #[test]
    fn proof94_extended_format_set_everywhere() {
        for c in EXT {
            assert_eq!(clean_app_id(&format!("app{c}x")), None, "id {c:?}");
            assert!(!slugify(&format!("Fire{c}fox")).contains(*c), "slug {c:?}");
            assert!(
                parse_url_shortcut(
                    "[InternetShortcut]\nURL=https://example.com/\n",
                    &format!("Bank{c}login")
                )
                .is_none(),
                "url name {c:?}"
            );
            assert!(
                parse_url_shortcut(
                    &format!("[InternetShortcut]\nURL=https://example.com/{c}\n"),
                    "Bank"
                )
                .is_none(),
                "url {c:?}"
            );
        }
        assert_eq!(slugify("Fire\u{3164}fox"), "fire-fox");
        assert_eq!(acronym("\u{3164}Task Manager"), "tm");
    }
    #[test]
    fn proof94_registry_refuses_format_spoofed_discovered_name() {
        let mut reg = Registry::with_suite();
        let mut e = suite_entries()[0].clone();
        e.id = "discovered:evil".into();
        e.source = AppSource::DesktopFile;
        e.name = "Bank\u{202e}login".into();
        assert_eq!(reg.add_discovered(vec![e]), 0);
        let mut e2 = suite_entries()[0].clone();
        e2.id = "discovered:evil2".into();
        e2.source = AppSource::DesktopFile;
        e2.name = "Crabby\u{180b}Files".into();
        assert_eq!(reg.add_discovered(vec![e2]), 0);
    }
}

#[cfg(test)]
mod proof106_tests {
    use super::*;
    #[test]
    fn proof106_canonical_parity_extra_format_set() {
        // Parity with agent-types/agent-host/office canonical set:
        // Egyptian format controls, unassigned specials and plane
        // noncharacters render as nothing/replacement and must not
        // split identity/display judgement.
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be format-spoof");
        }
        assert!(!(is_format_spoof('a')));
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    #[test]
    fn format_spoof_covers_every_cf_block() {
        // The Unicode Cf (format) characters the earlier set
        // missed: Arabic/Hebrew/Syriac format controls, Brahmi
        // number signs, Egyptian format controls.
        for c in [
            '\u{0600}',
            '\u{0605}',
            '\u{06dd}',
            '\u{070f}',
            '\u{0890}',
            '\u{0891}',
            '\u{08e2}',
            '\u{110bd}',
            '\u{110cd}',
            '\u{13441}',
            '\u{13442}',
            '\u{00ad}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{feff}',
            '\u{fff9}',
            '\u{e0001}',
            '\u{e0020}',
        ] {
            assert!(is_format_spoof(c), "{c:?} must be format-spoof");
            assert_eq!(clean_app_id(&format!("app{c}x")), None, "id {c:?}");
            assert!(!slugify(&format!("Fire{c}fox")).contains(c), "slug {c:?}");
        }
    }

    #[test]
    fn format_spoof_leaves_displayable_text_alone() {
        // Ordinary spaces and letters are not spoof characters:
        // discovered names containing them must stay listable.
        for c in [
            'a', 'Z', '0', ' ', '\u{00a0}', '\u{2003}', '\u{3000}', 'é', '日',
        ] {
            assert!(!is_format_spoof(c), "{c:?} must not be format-spoof");
        }
    }

    #[test]
    fn now_unix_is_sane() {
        // 2020-01-01 .. 2100-01-01: the test host clock is in
        // range, and the value is a real wall clock, not the
        // old silent epoch fallback.
        let now = now_unix();
        assert!((1_577_836_800..=MAX_UNIX_SECS).contains(&now), "{now}");
    }
}
