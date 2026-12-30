//! Crabby Search core: a Spotlight-like unified search model
//! over apps, files, settings, actions, calculator and
//! clipboard, with a provider trait, fuzzy ranking, frecency
//! recents/frequents, and a semantic agent API with
//! permissions, audit and undo.
//!
//! Pure Rust, no new dependencies. The GUI binary (`main.rs`)
//! renders the overlay on the shared Crabby UI engine.
//!
//! Honest limits: suite apps/settings/system-actions are
//! catalogs and OS installed apps are enumerated read-only
//! (`installed_apps`: .desktop/.app/Start Menu); executing any
//! of them returns a validated `agent::HostPlan` that the
//! overlay host spawns/opens (sibling/PATH program, gio launch,
//! xdg-open, crabby-shell settings page, loginctl/systemctl
//! system actions) and reports honestly when no program is
//! installed, files are a bounded live scan of a home subset
//! by default or the persistent CrabbyFiles index with
//! operator/content search when opted in (`file_search`,
//! `--index`/`--index-cache`; synchronous at open), index
//! maintenance executes through `index_executor::IndexHost`
//! (native watcher per platform - inotify/ReadDirectoryChangesW/FSEvents - polling fallback, + armed next-run timer, ticked by the
//! overlay loop; `--index-maintain` one-shot), clipboard
//! reads the real Crabby Clipboard store
//! (canonical default location or `--clipboard-store` /
//! `CRABBY_CLIPBOARD_STORE`, `--no-clipboard-store` opts
//! out; read-only, refreshes when the store file changes,
//! sensitive entries excluded), saved searches read/write
//! the saved-searches store (canonical default location or
//! `--saved-searches` / `CRABBY_SEARCH_SAVED_SEARCHES`,
//! `--no-saved-searches` opts out; refreshes when the store
//! file changes, foreign files never overwritten; demo
//! fixture labelled; with no usable per-user data directory
//! both stay honestly not wired; Enter applies the saved
//! query and records the run, Ctrl+S saves, Delete removes
//! with confirmation; see `store_paths`), the global-hotkey chord/overlay model
//! exists (`overlay`) but OS registration is the shell's
//! platform job, and the
//! agent API is a library facade, not a network endpoint.

pub mod agent;
pub mod calc;
pub mod explain;
pub mod federation;
pub mod file_search;
pub mod index_executor;
pub mod index_maintenance;
pub mod installed_apps;
pub mod model;
pub mod overlay;
pub mod overlay_chips;
pub use crabby_suite_ui::png;
pub mod providers;
pub mod query_recovery;
pub mod saved_searches;
pub mod settings_catalog;
pub mod smart_folder;
pub mod store_paths;
pub mod unit_convert;

pub use agent::{
    host_plan, ActionInfo, AgentApi, AgentPermissions, AuditEntry, DiagnosticView, Execution,
    ExplainView, FederationResultView, FederationView, ForgetPlanView, HostPlan,
    IndexMaintenanceView, RelaxationView, ResultView, RootPlanView, SavedSearchView,
    SavedSearchesView, SmartFolderMatchView, SmartFolderView, SuggestionView, MAX_EXPLAIN_RESULTS,
};
pub use explain::{
    explain_query, facet_counts, group_results, page_results, suggest_corrections,
    QueryExplanation, ResultGroup, ResultPage, Suggestion,
};
pub use federation::{
    candidates_from_search_items, plan_federation, plan_forget, sanitize_label, sanitize_query,
    Candidate as FederationCandidate, Caps as FederationCaps, FederationPlan, ForgetPlan,
    ForgetScope, ForgetStep, NavKey, NavState, PlannedResult, PrivacyPolicy, SanitizedQuery,
    Source as FederationSource, SourceGroup as FederationGroup, SuppressReason, Tier,
};
pub use file_search::{
    overlay_index_options, FileSearchHit, IndexOpenReport, IndexSource, IndexedFilesProvider,
    SavedSearch, SavedSearchError, SavedSearchStore,
};
pub use index_maintenance::{
    assess_index_health, exclusion_for, pattern_matches, plan_index_maintenance,
    ExclusionLabelFolder, HealthGrade, IndexHealth, MaintenanceConditions, MaintenancePlan,
    MaintenancePolicy, PreparedExclusionLabel, PreparedExclusions, RootAction, RootKind, RootPlan,
    RootState,
};
pub use installed_apps::{
    default_app_dirs, exec_program_name, parse_desktop_entry, parse_info_plist,
    scan_installed_apps, InstalledApp, InstalledAppsProvider, InstalledAppsReport,
};
pub use model::{
    fuzzy_score, human_size, parse_query, relative_time, score_item, tokenize_query, Category,
    Engine, History, ItemAction, ParsedQuery, Preview, Provider, QueryToken, ScoredItem,
    SearchItem, SourceStatus, MAX_CANDIDATES, MAX_HISTORY_ENTRIES, MAX_ITEM_ID_CHARS,
    MAX_ITEM_TITLE_CHARS, MAX_QUERY_TOKENS, MAX_SEARCH_QUERY_CHARS,
};
pub use overlay::{
    empty_state_message, hotkey_conflict, sanitize_query_text, sanitize_terminal_text,
    EscapeResult, HotkeyChord, OverlayState, ProviderHealth, RecentQueries, MAX_PROVIDERS,
    MAX_PROVIDER_LABEL_CHARS,
};
pub use overlay_chips::{
    build_overlay_chips, facet_chip_labels, ChipAction, ChipTone, OverlayChip, OverlayChips,
    MAX_DIAGNOSTIC_CHIPS, MAX_EXPLANATION_CHIPS, MAX_RECOVERY_CHIPS,
};
pub use png::{encode_png_argb, encode_png_rgba};
pub use providers::{
    conversion_item, conversion_item_from_id, demo_providers, demo_providers_with_saved,
    live_providers, live_providers_indexed, live_providers_indexed_with_clipboard,
    live_providers_indexed_with_clipboard_and_saved, live_providers_with_clipboard,
    live_providers_with_clipboard_and_saved, ClipboardProvider, FilesProvider,
    UnitConversionProvider,
};
pub use query_recovery::{
    diagnose_query, plan_relaxations, recovery_report, DiagnosticKind, QueryDiagnostic,
    RecoveryReport, Relaxation, RelaxationKind, Severity, KNOWN_OPERATORS,
};
pub use saved_searches::{saved_item_id, AppliedSavedSearch, SavedSearches, SavedSearchesProvider};
pub use settings_catalog::{
    is_openable_settings_page, settings_page, SettingsBackend, SettingsPage, LEGACY_SETTINGS_SLUGS,
    SETTINGS_PAGES,
};
pub use smart_folder::{
    evaluate_smart_folder, preset_smart_folders, smart_folder_from_text, smart_folder_to_text,
    validate_smart_folder, Criterion, FileEntry, FileKind, MatchMode, SmartFolder,
    SmartFolderResult, SmartMatch, SmartSort,
};
pub use store_paths::{
    default_clipboard_store_path, default_clipboard_store_path_from, default_saved_searches_path,
    default_saved_searches_path_from, resolve_clipboard_store_path,
    resolve_clipboard_store_path_from, resolve_saved_searches_path,
    resolve_saved_searches_path_from, CLIPBOARD_STORE_ENV, SAVED_SEARCHES_ENV,
};

/// True when `s` has more than `cap` chars, scanning at
/// most `cap + 1` of them: a length guard must never walk
/// a hostile megabyte string whole just to reject it
/// (chief1441). Exactly `s.chars().count() > cap`.
pub(crate) fn char_count_exceeds(s: &str, cap: usize) -> bool {
    // Byte length is an upper bound on char count, so a
    // short-enough byte string needs no scan at all.
    s.len() > cap && s.chars().take(cap + 1).count() > cap
}

/// The longest prefix of `s` with at most `cap` chars, plus
/// whether anything was cut: borrowed, so bounding a query
/// for diagnosis copies nothing (chief1441). Exactly
/// `s.chars().take(cap).collect::<String>()` as a slice.
pub(crate) fn bounded_char_prefix(s: &str, cap: usize) -> (&str, bool) {
    match s.char_indices().nth(cap) {
        Some((i, _)) => (&s[..i], true),
        None => (s, false),
    }
}

/// ASCII case-insensitive substring test, in place:
/// exactly `haystack.to_ascii_lowercase().contains(needle)`
/// for a lowercase ASCII `needle`, without allocating the
/// folded haystack (chief1441).
pub(crate) fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Wall-clock Unix seconds.
pub fn now_unix() -> i64 {
    foundation::time::now_unix()
}

/// Seeded history for demo/render mode so Recents/Frequents
/// are visible and labelled as demo.
pub fn demo_history(now: i64) -> History {
    let mut h = History::default();
    for (id, uses, age_secs) in [
        ("apps:terminal", 14, 1_800),
        ("apps:files", 22, 7_200),
        ("files:~/Documents/Quarterly report.pdf", 6, 86_400),
        ("settings:personalization.theme", 4, 2 * 86_400),
        ("apps:calculator", 9, 3 * 86_400),
        ("actions:theme-glass", 3, 4 * 86_400),
    ] {
        for _ in 0..uses {
            h.record(id, now - age_secs);
        }
    }
    h
}

#[cfg(test)]
mod search5_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn versioned_interpreters_and_windows_executable_shapes_refused() {
        for id in [
            "python3.11",
            "ruby3.2",
            "perl5",
            "php8.2",
            "lua5.4",
            "pythonw",
            "wsl",
            "busybox",
        ] {
            let meta = vec![("Program".to_string(), id.to_string())];
            assert!(
                host_plan(&ItemAction::LaunchApp(id.into()), &meta, "/home/u").is_none(),
                "{id} must not launch"
            );
        }
        for path in [
            r"C:\Users\u\Downloads\evil.exe.",
            r"C:\Users\u\Downloads\evil.exe ",
            r"C:\Users\u\Downloads\evil.exe::$DATA",
            r"C:\Users\u\Downloads\evil.hta",
            "/home/u/Downloads/evil.vbe",
        ] {
            let meta = vec![("Kind".to_string(), "File".to_string())];
            assert!(
                host_plan(&ItemAction::OpenPath(path.into()), &meta, "/home/u").is_none(),
                "{path} must not open"
            );
        }
    }

    #[test]
    fn screenshot_sleep_lock_need_confirmation_and_refusals_keep_quota() {
        let perms = AgentPermissions {
            can_execute: true,
            require_confirmation: true,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Engine::new(demo_providers(NOW)), perms).with_quota(
            crabby_agent_types::SessionQuota {
                max_requests: 100,
                max_mutations: 1,
                expires_at_unix: None,
            },
        );
        for id in ["actions:screenshot", "actions:sleep", "actions:lock-screen"] {
            assert!(api.execute(id, false, NOW).is_err(), "{id} unconfirmed");
        }
        // Refusals did not burn the single mutation.
        assert!(api.execute("actions:screenshot", true, NOW).is_ok());
    }

    #[test]
    fn sensitive_shapes_extended_and_linear() {
        for text in [
            "sk_live_51H7exampleexample",
            "ASIAIOSFODNN7EXAMPLE",
            "AIzaSyExampleExampleExample123",
            "glpat-exampleexample1234",
            "xoxa-exampleexample",
        ] {
            assert!(providers::looks_sensitive(text), "{text}");
        }
        let hostile = format!("x{}", "sk-".repeat(80_000));
        assert!(!providers::looks_sensitive(&hostile));
    }

    #[test]
    fn exclusion_spellings_and_long_glob() {
        assert!(pattern_matches("οδος", "ΟΔΟΣ/file"));
        let long = format!("{}.ssh", "**/".repeat(3000));
        let patterns = vec![long];
        assert!(exclusion_for(&patterns, ".ssh/id_rsa").is_some());
    }

    #[test]
    fn saved_store_truncation_refuses_save() {
        let mut text = String::from("# crabby-search saved searches v1\n");
        for i in 0..900 {
            text.push_str(&format!("name{i}\tquery{i}\t1\t0\t0\n"));
        }
        let store = SavedSearchStore::deserialize(&text);
        assert!(store.is_truncated());
        let path = std::env::temp_dir().join(format!("crabby-search5-{}.txt", std::process::id()));
        assert!(store.save(&path).is_err());
    }

    #[test]
    fn notshowin_past_cap_and_env_attached_options() {
        let fillers = (0..40)
            .map(|i| format!("Desk{i}"))
            .collect::<Vec<_>>()
            .join(";");
        let text = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x-bin\nNotShowIn={fillers};GNOME;\n"
        );
        assert!(
            parse_desktop_entry(&text, std::path::Path::new("/x.desktop"), Some("GNOME")).is_none()
        );
        assert_eq!(
            exec_program_name("env -uFOO realprog").as_deref(),
            Some("realprog")
        );
        assert_eq!(
            exec_program_name("env -C/tmp realprog").as_deref(),
            Some("realprog")
        );
    }

    #[test]
    fn query_recovery_or_diagnostic_and_phrase_injection() {
        assert!(!diagnose_query("size:garbage|report").is_empty());
        let relaxations = plan_relaxations("\"ext:pdf report\"");
        assert!(
            relaxations
                .iter()
                .all(|r| !r.query.split_whitespace().any(|w| w == "ext:pdf")),
            "{relaxations:?}"
        );
    }

    #[test]
    fn calc_and_unit_edges() {
        assert_eq!(calc::evaluate("sqrt(-1)^0"), None);
        assert_eq!(calc::evaluate("1^sqrt(-1)"), None);
        assert!(unit_convert::parse_conversion("1e308 km 1 m in mi").is_some());
        let neg = unit_convert::parse_conversion("-0 ft 6 in in cm").unwrap();
        assert!(neg.result < 0.0, "{}", neg.result);
    }
}

#[cfg(test)]
mod search7_tests {
    use super::*;

    #[test]
    fn sensitive_format_and_glued_prefix() {
        assert!(providers::looks_sensitive("ghp_\u{200b}aaaaaaaaaaaaaaaa"));
        assert!(providers::looks_sensitive("xghp_aaaaaaaaaaaaaaaa"));
        assert!(!providers::looks_sensitive("task-1234567890123456"));
    }

    #[test]
    fn recent_deserialize_drops_sensitive() {
        let text = "crabby-search-queries\t1\nghp_aaaaaaaaaaaaaaaa\nreport\n";
        let q = overlay::RecentQueries::deserialize(text);
        assert_eq!(q.list(), &["report".to_string()]);
    }

    #[test]
    fn long_collapsing_exclusion_honoured() {
        let patterns = vec![format!("{}.key", "*".repeat(9000))];
        assert!(index_maintenance::exclusion_for(&patterns, "secret.key").is_some());
        let patterns = vec![format!("private{}secret", "/".repeat(9000))];
        assert!(index_maintenance::exclusion_for(&patterns, "private/secret").is_some());
    }

    #[test]
    fn kilobit_is_not_kilobyte() {
        let c = unit_convert::parse_conversion("8 Kb in KB").unwrap();
        assert!((c.result - 1.0).abs() < 1e-9, "{}", c.result);
    }

    #[test]
    fn truncated_query_no_fix_or_relaxation() {
        let long = format!("ext:pdf {}", "word ".repeat(5000));
        assert!(query_recovery::diagnose_query(&long)
            .iter()
            .all(|d| d.fix.is_none()));
        assert!(query_recovery::plan_relaxations(&long).is_empty());
    }
}

#[cfg(test)]
mod chief1441_tests {
    use super::*;

    #[test]
    fn chief1441_bounded_guards_match_full_counts() {
        for s in ["", "a", "abcd", "ééé", "aébcdef", "𝄞𝄞𝄞"] {
            for cap in [0usize, 1, 3, 6, 100] {
                assert_eq!(
                    char_count_exceeds(s, cap),
                    s.chars().count() > cap,
                    "{s:?} cap {cap}"
                );
                let (prefix, truncated) = bounded_char_prefix(s, cap);
                assert_eq!(
                    prefix,
                    s.chars().take(cap).collect::<String>(),
                    "{s:?} cap {cap}"
                );
                assert_eq!(truncated, s.chars().count() > cap, "{s:?} cap {cap}");
            }
        }
        let hostile = "x".repeat(1_000_000);
        assert!(char_count_exceeds(&hostile, 512));
        assert_eq!(bounded_char_prefix(&hostile, 512).0.len(), 512);
    }

    #[test]
    fn chief1441_contains_ascii_ci_matches_folded_contains() {
        for (hay, needle) in [
            ("Sensitive data", "sensitive"),
            ("SENSITIVE", "sensitive"),
            ("entries: 3", "entries"),
            ("hidden", "entries"),
            ("éSensitive", "sensitive"),
            ("", "x"),
            ("abc", ""),
            ("ab", "abc"),
        ] {
            // Empty needle is the one deliberate difference:
            // callers only test non-empty words, and the
            // helper answers false instead of true.
            let want = !needle.is_empty() && hay.to_ascii_lowercase().contains(needle);
            assert_eq!(contains_ascii_ci(hay, needle), want, "{hay:?} {needle:?}");
        }
    }
}

#[cfg(test)]
mod chief1541_lane5b_tests {
    use super::*;

    #[test]
    fn chief1541_now_unix_delegates_to_foundation() {
        let a = now_unix();
        let b = foundation::time::now_unix();
        assert!(a > 1_700_000_000, "{a}");
        assert!((a - b).abs() <= 1, "{a} vs {b}");
    }
}
