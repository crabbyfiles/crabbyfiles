//! Settings page registry: renders the `settings_*.rs` model
//! modules that previously existed only as tested models.
//!
//! Each module registers one page under a core [`Category`]; the
//! shell appends its rows (converted to the generic [`Row`] the
//! panel already draws) below the core rows, with scrolling,
//! search across every category, and deep-links
//! (`settings://<category>/<row-id>`).
//!
//! Honesty: extension rows are stored preferences until a backend
//! applies them — their descriptions say so, every write is
//! confirmation-gated. The twenty host-executor surfaces apply
//! to the host on every confirmed write, reporting the
//! executor's outcome: seventeen through this registry (the
//! round-1 input, accessibility, time & language, multitasking,
//! privacy, search, storage and apps pages, plus the round-2
//! accounts, devices, display, gaming, notifications,
//! personalization, power, sound and system-update pages, the
//! latter dispatched via
//! `settings_applet_backends::non_applet_host_outcome`), and
//! explorer options, speech and advanced/environment through
//! the applet-backend dispatch
//! (`settings_applet_backends::applet_host_outcome`) after
//! their backend state syncs. Registry host pages also carry
//! an "Apply to host now" button, reporting the executor's
//! Applied/Partial/Refused outcome per leg. Backend button/write
//! rows are the
//! exception: confirming runs the allowlisted backend executor
//! (devices, power session/profile, network radios/proxy/DNS,
//! update check/reset, sound test/reset/mono/spatial/EQ/mic,
//! gaming game mode, account sign-in; dispatched personalization
//! theme/accent/wallpaper, notifications DND, and Win/mac display
//! mode/scale likewise) and reports its parsed outcome instead of
//! storing a "requested" override. Every other write is
//! confirmation-gated by the shell, and confirmed writes persist
//! as `ext.<module>.<row-id>` overrides in the shared settings
//! file via the merge-save in [`crate::settings`], never by
//! truncating it. Confirmed writes and clears are journaled
//! (`settings-journal.txt`, sensitive values dropped) so
//! [`undo_last_ext_write`] / [`redo_last_ext_write`] can
//! restore the previous override. Dispatched rows share the
//! core backend; the
//! 16 text-form Control Panel applet modules sync into guarded
//! backend state files (plus environment.d / fontconfig /
//! systemd user units where a real consumer exists) via
//! [`crate::settings_applet_backends`], with applied-vs-stored
//! status reported per write. Modules with a native `rows()`
//! use it; modules without one render their serialized model
//! defaults; the Control Panel applet catalogue renders as
//! deep-link rows.

use foundation::{Config, ConfigValue};

use crate::settings::{self, Action, Category, Confirmation, Row, RowKind};
use crate::{
    settings_accessibility, settings_accounts, settings_applet_backends, settings_apps,
    settings_charmap, settings_color, settings_config_editor, settings_control_applets,
    settings_devices, settings_display, settings_env, settings_explorer_options, settings_family,
    settings_fonts, settings_gaming, settings_input, settings_multitasking, settings_network,
    settings_notifications, settings_optimize, settings_personalization, settings_phone_modem,
    settings_policy, settings_power, settings_power_plans, settings_privacy_security,
    settings_remote, settings_scheduler, settings_search, settings_sound, settings_speech,
    settings_storage, settings_storage_spaces, settings_system_update, settings_time_language,
    settings_troubleshoot,
};

/// One registered extension page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Page {
    /// Module slug; row ids are `ext.<module>.<native-id>`.
    pub module: &'static str,
    pub title: &'static str,
    pub category: Category,
    /// Search synonyms beyond the title.
    pub keywords: &'static str,
}

pub const PAGES: &[Page] = &[
    Page {
        module: "display",
        title: "Display (advanced)",
        category: Category::Display,
        keywords: "resolution scale orientation hdr night light monitor refresh",
    },
    Page {
        module: "sound",
        title: "Sound (advanced)",
        category: Category::Sound,
        keywords: "audio output input microphone volume balance device",
    },
    Page {
        module: "notifications",
        title: "Notifications & Focus",
        category: Category::Sound,
        keywords: "alerts banner do not disturb focus lock screen badge",
    },
    Page {
        module: "network",
        title: "Network (advanced)",
        category: Category::Network,
        keywords: "wifi ethernet vpn proxy dns ip firewall hotspot metered",
    },
    Page {
        module: "power",
        title: "Power & Battery (advanced)",
        category: Category::Power,
        keywords: "battery saver sleep hibernate lid charge wake energy",
    },
    Page {
        module: "storage",
        title: "Storage (advanced)",
        category: Category::Storage,
        keywords: "disk cleanup sense save locations temp low space",
    },
    Page {
        module: "devices",
        title: "Bluetooth & Devices",
        category: Category::Bluetooth,
        keywords: "bluetooth usb printer scanner camera pen autoplay pairing",
    },
    Page {
        module: "apps",
        title: "Apps",
        category: Category::DefaultApps,
        keywords: "installed defaults startup optional features permissions uninstall",
    },
    Page {
        module: "control_applets",
        title: "Control Panel",
        category: Category::DefaultApps,
        keywords: "control panel applets classic cpl msc device manager programs",
    },
    Page {
        module: "search",
        title: "Search",
        category: Category::Startup,
        keywords: "indexing semantic web search history find files",
    },
    Page {
        module: "personalization",
        title: "Personalization (advanced)",
        category: Category::Personalization,
        keywords: "theme accent wallpaper start taskbar font cursor lock screen",
    },
    Page {
        module: "multitasking",
        title: "Multitasking",
        category: Category::Personalization,
        keywords: "snap alt-tab workspaces tiling virtual desktops shake",
    },
    Page {
        module: "gaming",
        title: "Gaming (advanced)",
        category: Category::Gaming,
        keywords: "game mode overlay capture gpu controller proton fps",
    },
    Page {
        module: "accounts",
        title: "Accounts",
        category: Category::Users,
        keywords: "sign-in family sync email agent access password pin",
    },
    Page {
        module: "time_language",
        title: "Time & Language (advanced)",
        category: Category::TimeLanguage,
        keywords: "date time region language keyboard speech timezone",
    },
    Page {
        module: "system_update",
        title: "System & Update",
        category: Category::Update,
        keywords: "about recovery remote desktop clipboard update restart",
    },
    Page {
        module: "privacy_security",
        title: "Privacy & Security",
        category: Category::Privacy,
        keywords: "permissions location microphone camera security agent",
    },
    Page {
        module: "accessibility",
        title: "Accessibility (advanced)",
        category: Category::Accessibility,
        keywords: "vision hearing mobility magnifier narrator captions sticky keys contrast",
    },
    Page {
        module: "input",
        title: "Input",
        category: Category::Accessibility,
        keywords: "mouse pointer touchpad keyboard pen touch speed scroll",
    },
    Page {
        module: "advanced",
        title: "Advanced System Settings",
        category: Category::Update,
        keywords: "environment variables performance startup recovery sysdm advanced",
    },
    Page {
        module: "scheduler",
        title: "Task Scheduler",
        category: Category::Startup,
        keywords: "scheduled tasks cron trigger logon boot timer automation",
    },
    Page {
        module: "optimize",
        title: "Optimize Drives",
        category: Category::Storage,
        keywords: "defrag trim ssd hdd fragmentation optimize drives dfrgui",
    },
    Page {
        module: "troubleshooting",
        title: "Troubleshooting",
        category: Category::Update,
        keywords: "troubleshooter diagnostics fix problems guided repair",
    },
    Page {
        module: "storage_spaces",
        title: "Storage Spaces",
        category: Category::Storage,
        keywords: "storage pool raid mirror parity pooled volumes resiliency",
    },
    Page {
        module: "policy",
        title: "Group Policy",
        category: Category::Update,
        keywords: "group policy gpedit administrative templates computer user configuration",
    },
    Page {
        module: "config_editor",
        title: "Configuration Editor",
        category: Category::Update,
        keywords: "registry regedit configuration tree keys values export import",
    },
    Page {
        module: "color",
        title: "Color Management",
        category: Category::Display,
        keywords: "icc profile color management calibrate display printer rendering intent",
    },
    Page {
        module: "fonts",
        title: "Fonts",
        category: Category::Personalization,
        keywords: "fonts install font preview typefaces families hide",
    },
    Page {
        module: "charmap",
        title: "Character Map",
        category: Category::Accessibility,
        keywords: "character map charmap unicode symbols special characters copy glyph",
    },
    Page {
        module: "remote",
        title: "Remote Settings",
        category: Category::Network,
        keywords: "remote desktop remote assistance allow remote connections rdp",
    },
    Page {
        module: "power_plans",
        title: "Power Options",
        category: Category::Power,
        keywords: "power plan sleep hibernate screen timeout battery powercfg",
    },
    Page {
        module: "phone_modem",
        title: "Phone and Modem",
        category: Category::Network,
        keywords: "phone modem dialing rules area code telephon",
    },
    Page {
        module: "graphics_diag",
        title: "Graphics Diagnostic",
        category: Category::Display,
        keywords: "dxdiag graphics diagnostics gpu driver display adapter report",
    },
    Page {
        module: "family",
        title: "Family Safety",
        category: Category::Users,
        keywords: "family safety parental controls child account screen time limits",
    },
    Page {
        module: "explorer_options",
        title: "File Explorer Options",
        category: Category::Personalization,
        keywords: "folder options file explorer show hidden files extensions single click",
    },
    Page {
        module: "speech",
        title: "Speech Recognition",
        category: Category::Accessibility,
        keywords: "speech recognition voice control dictation microphone setup",
    },
];

pub fn page_for_module(module: &str) -> Option<&'static Page> {
    PAGES.iter().find(|p| p.module == module)
}

pub fn pages_for_category(cat: Category) -> Vec<&'static Page> {
    PAGES.iter().filter(|p| p.category == cat).collect()
}

fn ext_id(module: &str, native: &str) -> String {
    format!("ext.{module}.{native}")
}

pub fn is_ext_id(id: &str) -> bool {
    id.starts_with("ext.")
}

/// Owed verification, named in every bundle report: real-hardware
/// registry smoke on Windows/macOS/Linux (every page renders,
/// confirmed writes apply or refuse honestly per leg, deep-links
/// land, undo/redo restore). Owner: chief/hardware. Not claimed
/// done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware settings-registry smoke on Windows/macOS/Linux; owner chief/hardware";

/// Longest accepted extension row id. Real ids are a module slug
/// plus a native id, far below this; longer is malformed by
/// construction and is judged on length before any scan/clone.
pub const MAX_EXT_ID_BYTES: usize = 256;

/// One identity segment: ASCII alphanumeric plus `_`/`-`, with a
/// visible alphanumeric somewhere (never punctuation-only, never
/// Cf/invisible/control/whitespace — those are not in the class
/// at all, so the whole invisible/default-ignorable class is
/// refused by construction rather than by list).
fn valid_id_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 96
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && seg.bytes().any(|b| b.is_ascii_alphanumeric())
}

/// A well-formed extension row id naming a registered module:
/// `ext.<module>.<native>` with identity segments only. Forged,
/// padded, folded, Cf-bearing, or separator-smuggled ids are
/// refused as identities, never sanitized into a different row's
/// override key (the old `override_key` mapped every foreign
/// character to `_`, so `ext.x.a:b`, `ext.x.a/b` and
/// `ext.x.a_b` all wrote the same key).
pub fn valid_ext_id(id: &str) -> bool {
    if id.len() > MAX_EXT_ID_BYTES {
        return false;
    }
    let Some(rest) = id.strip_prefix("ext.") else {
        return false;
    };
    let Some((module, native)) = rest.split_once('.') else {
        return false;
    };
    page_for_module(module).is_some()
        && native.split('.').all(|seg| {
            valid_id_segment(seg)
                && seg.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                })
        })
}

/// Config key holding a confirmed override for an extension row.
/// Identity for every valid id; callers judge [`valid_ext_id`]
/// first and refuse anything else, so no sanitizing happens here.
fn override_key(id: &str) -> String {
    id.to_string()
}

/// Generative identity fold for judging folded spellings of a
/// config key or a short value token: fullwidth to ASCII, case
/// and accents folded (via the bundle fold), leet respellings
/// mapped back, and every separator / Cf / invisible / combining
/// character dropped, so `agent.enabled`, `AGENT-ENABLED`,
/// `agent\u{200b}.enabled`, fullwidth and `agent.enab1ed` are
/// one folded identity. Bounded: judged on length before scan,
/// `None` past the cap (a flood token matches nothing).
fn fold_identity(s: &str) -> Option<String> {
    if s.len() > 512 {
        return None;
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let c = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            _ => c,
        };
        if crate::settings_deeplink::is_invisible_char(c)
            || c.is_control()
            || c.is_whitespace()
            || matches!(c, '.' | '_' | '-' | '/' | '\\' | ':' | ';' | ',')
        {
            continue;
        }
        let c = match c {
            '0' => 'o',
            '1' | '|' => 'l',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            _ => c,
        };
        out.push(c);
    }
    Some(crate::settings_bundle::fold(&out))
}

/// Restrictiveness rank of a stored value token, by class:
/// 0 restrictive (off/deny/ask/manual/never/...), 2 permissive
/// (on/allow/always/auto/...), 1 anything else. Judged on the
/// folded token, stem-prefix based, so folded/split/leet
/// spellings rank with their canonical form. Duplicate and
/// folded-duplicate overrides merge to the lowest rank in both
/// orders; a folded spelling may only ever restrict, never
/// grant.
fn value_rank(value: &str) -> u8 {
    let Some(folded) = fold_identity(value) else {
        return 1;
    };
    const RESTRICTIVE: &[&str] = &[
        "off", "false", "no", "never", "deny", "denied", "ask", "manual", "disabled", "disable",
        "blocked", "block", "locked", "lock", "none", "o", "private", "strict", "confirm",
    ];
    const PERMISSIVE: &[&str] = &[
        "on", "true", "yes", "always", "allow", "allowed", "auto", "enabled", "enable", "unlocked",
        "l", "public", "open",
    ];
    // "0"/"1" fold to "o"/"l" above; a bare numeric token that
    // is not 0/1 is a stepper value, ranked neutral here and
    // merged by magnitude where both sides are numeric.
    if RESTRICTIVE.iter().any(|t| {
        folded == *t
            || folded.starts_with(t)
                && folded.len() > t.len()
                && !folded[t.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
    }) {
        return 0;
    }
    if PERMISSIVE.iter().any(|t| folded == *t) {
        return 2;
    }
    // Compound restrictive tokens (`denyall`, `askfirst`,
    // `manualonly`) arm on their stem; compound permissive
    // tokens do not grant on a stem alone.
    if ["deny", "ask", "manual", "never", "disabled", "blocked"]
        .iter()
        .any(|t| folded.starts_with(t))
    {
        return 0;
    }
    1
}

/// Boolean judgement for a stored toggle value. Canonical
/// `on`/`true` grants and `off`/`false` restricts; any folded
/// restrictive spelling (`OFF`, `0ff`, fullwidth, split,
/// padded) also restricts, so a wrong-spelled restrictive
/// value fails closed instead of falling back to a permissive
/// default. A folded permissive spelling never grants: only
/// the canonical spelling turns a toggle on.
fn judge_bool(value: &str) -> Option<bool> {
    match value {
        "on" | "true" => return Some(true),
        "off" | "false" => return Some(false),
        _ => {}
    }
    if value.len() > 64 {
        return None;
    }
    if value_rank(value) == 0 {
        // Only bool-shaped restrictive tokens judge a toggle;
        // `ask`/`manual` are choice restrictions, not booleans.
        let folded = fold_identity(value)?;
        if matches!(
            folded.as_str(),
            "off" | "false" | "no" | "never" | "disabled" | "disable" | "blocked" | "o"
        ) {
            return Some(false);
        }
    }
    None
}

/// Bounded, credential-redacting render for labels, ids and
/// values echoed in status/confirmation/error text. Benign
/// in-cap text renders exactly; credential-shaped material is
/// redacted by the change-history judgement (folded/split/
/// leet/entity/percent/fullwidth assignment, bearer/basic,
/// userinfo — one judgement for every sink), and floods keep
/// a bounded head with an explicit truncation marker.
fn render_bounded(s: &str) -> String {
    let probe = crate::settings_change_history::bounded_echo(s);
    if probe.contains("[redacted]") {
        return probe;
    }
    // Strip control/invisible before the length bound so a
    // padded flood cannot shield its tail, then bound.
    if s.len() <= 512
        && !s
            .chars()
            .any(|c| c.is_control() || crate::settings_deeplink::is_invisible_char(c))
    {
        return crate::core::bounded_echo(s);
    }
    let clean: String = s
        .chars()
        .take(1024)
        .filter(|c| !c.is_control() && !crate::settings_deeplink::is_invisible_char(*c))
        .collect();
    crate::core::bounded_echo(&clean)
}

fn row(module: &str, native: &str, label: String, desc: String, kind: RowKind) -> Row {
    Row {
        id: ext_id(module, native),
        label,
        desc,
        kind,
    }
}

/// Convert a model module's native rows (unprefixed ids) to
/// registry rows.
fn native(module: &str, rows: Vec<Row>) -> Vec<Row> {
    rows.into_iter()
        .map(|r| row(module, &r.id, r.label, r.desc, r.kind))
        .collect()
}

fn header(page: &Page) -> Row {
    Row {
        id: format!("ext.{}.__header", page.module),
        label: page.title.to_string(),
        desc: if is_host_module(page.module) {
            "Advanced rows: confirmed changes apply to the host; partial/refused legs are reported by name"
                .into()
        } else {
            "Advanced rows: shared core settings apply live; the rest are stored preferences".into()
        },
        kind: RowKind::Info("More".into()),
    }
}

// ---------- stepper specs (shell-next10) ----------
//
// Steppers were percent-only in the registry: non-percent rows
// (hover delay ms, snap gap px, repeat rate /s, retention days)
// refused every write, percent rows outside 0..=100 (speaking
// rate 50..=200%, master ratio 20..=80%) were clamped to the
// wrong range, and host-apply replay divided every delta by 5
// regardless of the native step size. The table below is sourced
// from the native `apply` functions in settings_multitasking and
// settings_time_language (step, min, max per native id); unknown
// percent steppers keep the historic 5%/0..=100 behaviour and
// unknown unit steppers step by unit with wide bounds. One spec
// drives the GUI write, the stored-override overlay, and replay,
// so the three cannot drift.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepperSpec {
    pub step: i64,
    pub min: i64,
    pub max: i64,
    pub unit: &'static str,
}

/// (native id suffix, step, min, max, unit) from native apply().
const STEPPER_SPECS: &[(&str, i64, i64, i64, &str)] = &[
    // settings_accessibility validated numeric types (step/min/max
    // mirror the model; a stored value outside is ignored, never
    // clamped into a different setting)
    ("vision.text_scale_pct", 5, 80, 225, "%"),
    ("vision.text_spacing_pct", 5, 100, 200, "%"),
    ("vision.cursor_size_px", 4, 16, 128, "px"),
    ("vision.focus_indicator_px", 1, 1, 8, "px"),
    ("vision.magnifier.zoom_pct", 25, 100, 1600, "%"),
    ("vision.narrator.rate_wpm", 10, 80, 450, ""),
    ("vision.narrator.pitch_pct", 5, 50, 200, "%"),
    ("vision.narrator.volume_pct", 5, 0, 100, "%"),
    ("vision.color_filter.intensity_pct", 5, 0, 100, "%"),
    ("hearing.captions.font_scale_pct", 25, 75, 300, "%"),
    ("hearing.captions.background_opacity_pct", 5, 0, 100, "%"),
    ("hearing.audio_balance_pct", 5, -100, 100, "%"),
    ("mobility.filter_keys.slow_keys_delay_ms", 50, 0, 2000, "ms"),
    (
        "mobility.filter_keys.bounce_keys_delay_ms",
        50,
        0,
        2000,
        "ms",
    ),
    ("mobility.filter_keys.repeat_delay_ms", 50, 0, 2000, "ms"),
    ("mobility.filter_keys.repeat_rate_per_sec", 1, 0, 30, "/s"),
    ("mobility.mouse_keys.max_speed_px_per_sec", 50, 10, 5000, ""),
    ("mobility.mouse_keys.acceleration_ms", 100, 0, 5000, "ms"),
    ("mobility.dwell_click.dwell_time_ms", 100, 200, 5000, "ms"),
    ("mobility.dwell_click.movement_tolerance_px", 1, 0, 64, "px"),
    ("agent.session_timeout_minutes", 5, 1, 480, "min"),
    ("agent.audit.retention_days", 5, 1, 365, "days"),
    // settings_multitasking::apply
    ("snap.hover_delay_ms", 100, 0, 2000, "ms"),
    ("snap.gap_px", 2, 0, 32, "px"),
    ("alt_tab.thumbnail_width_px", 20, 96, 480, "px"),
    ("alt_tab.delay_ms", 50, 0, 1000, "ms"),
    ("workspaces.count", 1, 1, 16, ""),
    ("tiling.inner_gap_px", 2, 0, 64, "px"),
    ("tiling.outer_gap_px", 2, 0, 64, "px"),
    ("tiling.master_ratio_pct", 5, 20, 80, "%"),
    ("tiling.master_count", 1, 1, 4, ""),
    ("tiling.border_width_px", 1, 0, 8, "px"),
    ("tiling.focus_delay_ms", 100, 0, 2000, "ms"),
    ("shake.threshold_px", 5, 8, 200, "px"),
    ("shake.required_reversals", 1, 2, 8, ""),
    ("shake.window_ms", 100, 300, 3000, "ms"),
    ("backgrounds.slideshow_interval_min", 5, 1, 1440, "min"),
    ("agent.session_grant_minutes", 5, 0, 480, "min"),
    ("audit.retention_days", 5, 1, 365, "days"),
    ("audit.max_entries", 1000, 100, 100_000, ""),
    // settings_time_language::apply
    ("keyboard.repeat_delay_ms", 50, 100, 1000, "ms"),
    ("keyboard.repeat_rate_per_sec", 5, 1, 50, "/s"),
    ("speech.tts_rate_pct", 10, 50, 200, "%"),
    ("agent.audit.retention_days", 30, 7, 3650, "days"),
    // settings_gaming model bound (replay buffer <= 3600 s)
    ("gaming.captures.replay_buffer", 5, 0, 3600, "s"),
];

/// Spec for a stepper row id + current value label. `None` only
/// when the label carries no number at all (not a real stepper).
pub fn stepper_spec(row_id: &str, label: &str) -> Option<StepperSpec> {
    // Judged on length before any suffix scan: a flood id is not
    // a stepper row.
    if row_id.len() > MAX_EXT_ID_BYTES || label.len() > 64 {
        return None;
    }
    // `agent.audit.retention_days` exists in two modules with
    // different validated ranges; the module segment decides,
    // never table order (the multitasking `audit.retention_days`
    // suffix would otherwise shadow the time-language spec).
    if row_id.ends_with(".agent.audit.retention_days") || row_id == "agent.audit.retention_days" {
        return Some(if row_id.starts_with("ext.time_language.") {
            StepperSpec {
                step: 30,
                min: 7,
                max: 3650,
                unit: "days",
            }
        } else {
            StepperSpec {
                step: 5,
                min: 1,
                max: 365,
                unit: "days",
            }
        });
    }
    for (suffix, step, min, max, unit) in STEPPER_SPECS {
        if row_id == *suffix
            || row_id
                .strip_suffix(suffix)
                .is_some_and(|head| head.ends_with('.'))
        {
            return Some(StepperSpec {
                step: *step,
                min: *min,
                max: *max,
                unit,
            });
        }
    }
    parse_stepper_number(label)?;
    let unit = stepper_unit(label);
    Some(match unit {
        "%" => StepperSpec {
            step: 5,
            min: 0,
            max: 100,
            unit: "%",
        },
        "ms" => StepperSpec {
            step: 50,
            min: 0,
            max: 10_000,
            unit: "ms",
        },
        "px" => StepperSpec {
            step: 2,
            min: 0,
            max: 512,
            unit: "px",
        },
        "min" => StepperSpec {
            step: 5,
            min: 0,
            max: 1440,
            unit: "min",
        },
        "s" => StepperSpec {
            step: 5,
            min: 0,
            max: 3600,
            unit: "s",
        },
        "days" => StepperSpec {
            step: 5,
            min: 0,
            max: 3650,
            unit: "days",
        },
        "/s" => StepperSpec {
            step: 1,
            min: 0,
            max: 240,
            unit: "/s",
        },
        _ => StepperSpec {
            step: 1,
            min: 0,
            max: 1000,
            unit: "",
        },
    })
}

/// Strict stepper value: an integer with an optional exact
/// unit suffix in canonical spelling ("600 ms", "110%",
/// "30/s", "42"). Padded, signed-plus, decimal, fullwidth,
/// Cf-bearing, or junk-suffixed spellings (`50junk`, ` 50`,
/// `50 %`, `+50`) are refused, never prefix-parsed or trimmed
/// into a value the user did not confirm. Judged on length
/// before any scan.
fn parse_stepper_value(s: &str) -> Option<(i64, &'static str)> {
    if s.is_empty() || s.len() > 32 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = usize::from(bytes[0] == b'-');
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return None;
    }
    let n: i64 = s[..i].parse().ok()?;
    let rest = &s[i..];
    let unit = match rest {
        "" => "",
        "%" => "%",
        "/s" => "/s",
        " ms" => "ms",
        " px" => "px",
        " min" => "min",
        " days" => "days",
        " s" => "s",
        _ => return None,
    };
    Some((n, unit))
}

/// Integer of a stepper label/value ("600 ms" -> 600,
/// "110%" -> 110, "30/s" -> 30), strict per
/// [`parse_stepper_value`]. None when malformed.
pub fn parse_stepper_number(s: &str) -> Option<i64> {
    parse_stepper_value(s).map(|(n, _)| n)
}

fn stepper_unit(label: &str) -> &'static str {
    parse_stepper_value(label).map(|(_, u)| u).unwrap_or("")
}

pub fn format_stepper_value(spec: &StepperSpec, n: i64) -> String {
    match spec.unit {
        "" => format!("{n}"),
        "%" | "/s" => format!("{n}{}", spec.unit),
        unit => format!("{n} {unit}"),
    }
}

/// One stepper write: current label + delta steps -> stored
/// value, clamped to the spec range. Shared by GUI/agent/batch.
pub fn stepper_write_value(row_id: &str, label: &str, delta: i32) -> Option<String> {
    let spec = stepper_spec(row_id, label)?;
    let cur = parse_stepper_number(label)?;
    // Saturating: a forged label at i64::MAX must clamp to the
    // spec range, not panic on add-overflow before the clamp.
    let next = cur
        .saturating_add((delta as i64).saturating_mul(spec.step))
        .clamp(spec.min, spec.max);
    Some(format_stepper_value(&spec, next))
}

/// Apply a persisted override (if any) to a converted row so the
/// panel shows the confirmed stored value, not the model default.
fn apply_override(cfg: &Config, r: &mut Row) {
    if !valid_ext_id(&r.id) {
        return;
    }
    let Some(v) = cfg.get_string(&override_key(&r.id)) else {
        return;
    };
    apply_value(r, v, "stored override");
}

/// Apply one stored/backend scalar value to a row, strict by
/// kind: a value that does not match the row kind is ignored
/// (model default shows), never coerced. Backend state stores
/// booleans as true/false where overrides store on/off; both
/// spellings are accepted for toggles here because both sources
/// are Crabby-written, and the desc suffix says which one won.
fn apply_value(r: &mut Row, v: &str, source: &str) {
    // Strict: a hand-edited/corrupt override that does not match
    // the row kind is ignored (model default shows), never
    // coerced — "yes"/"1"/"150%" must not silently flip a toggle
    // or peg a stepper.
    // Judged on length before any scan/clone: a flood value
    // matches no toggle, option, or stepper.
    if v.len() > 8192 {
        return;
    }
    let row_id = r.id.clone();
    let applied = match &mut r.kind {
        // Canonical on/true grants; a folded restrictive
        // spelling restricts (fail closed); a folded permissive
        // spelling never grants. See `judge_bool`.
        RowKind::Toggle { on, .. } => match judge_bool(v) {
            Some(want) => {
                *on = want;
                true
            }
            None => false,
        },
        RowKind::Choice { options, selected } => {
            // Exact option grants; a folded spelling may only
            // select a restrictive option, never a permissive
            // one, and duplicate folded options resolve to the
            // most restrictive.
            let exact = options
                .iter()
                .take(4096)
                .position(|o| o.len() <= 8192 && o == v);
            let folded = if exact.is_none() && value_rank(v) == 0 {
                let fv = fold_identity(v);
                options
                    .iter()
                    .take(4096)
                    .position(|o| o.len() <= 8192 && value_rank(o) == 0 && fold_identity(o) == fv)
            } else {
                None
            };
            match exact.or(folded) {
                Some(i) => {
                    *selected = i;
                    true
                }
                None => false,
            }
        }
        RowKind::Stepper { label, frac } => {
            // Spec-driven: non-percent units and ranges outside
            // 0..=100 are real values, not corruption. A stored
            // value outside the spec range, or carrying a
            // different unit than the row's spec, is ignored —
            // `50 ms` never lands on a percent row.
            match (stepper_spec(&row_id, label), parse_stepper_value(v)) {
                (Some(spec), Some((n, unit)))
                    if (spec.min..=spec.max).contains(&n)
                        && (unit.is_empty() || unit == spec.unit) =>
                {
                    *label = format_stepper_value(&spec, n);
                    *frac = if spec.max > spec.min {
                        (n - spec.min) as f32 / (spec.max - spec.min) as f32
                    } else {
                        0.0
                    };
                    true
                }
                _ => false,
            }
        }
        _ => false,
    };
    if !applied {
        return;
    }
    if r.desc.len() <= 4096 && !r.desc.contains(source) {
        r.desc = format!("{} ({source})", r.desc);
    }
}

/// Rows for one registered page, overrides applied.
pub fn module_rows(page: &Page) -> Vec<Row> {
    let cfg = settings::load_config_file();
    module_rows_with(page, &cfg)
}

pub fn module_rows_with(page: &Page, cfg: &Config) -> Vec<Row> {
    module_rows_with_snapshot(page, cfg, &settings::Snapshot::default())
}

/// Like `module_rows_with`, but dispatched core rows read their
/// live value through the caller's real hardware snapshot, so
/// conditionally-writable rows (resolution / printers /
/// default apps, which only exist when the snapshot sees the
/// hardware) get the core-value overlay instead of silently
/// keeping the extension model default.
pub fn module_rows_with_snapshot(page: &Page, cfg: &Config, snap: &settings::Snapshot) -> Vec<Row> {
    let mut rows = native_rows(page.module);
    if is_host_module(page.module) {
        rows.insert(0, host_apply_row(page.module, cfg));
        if page.module == "storage" {
            use crate::settings_bundle::{chrome, Chrome, Lang};
            let lang = Lang::from_id(cfg.get_string("time.language").unwrap_or("en-us"));
            rows.insert(
                1,
                row(
                    page.module,
                    "host.cleanup_now",
                    chrome(Chrome::CleanupNow, lang).to_string(),
                    "Permanently deletes trash contents and the thumbnail cache now. Asks first; counts are measured after deletion."
                        .into(),
                    RowKind::Button {
                        label: "Clean up".into(),
                        danger: true,
                    },
                ),
            );
        }
    }
    // Dedupe by id (some modules repeat ids across sections).
    let mut seen = std::collections::BTreeSet::new();
    rows.retain(|r| seen.insert(r.id.clone()));
    // Applet backend state overlays under confirmed overrides:
    // the panel shows what the backend file actually holds, and
    // an override that has not synced yet still wins.
    let backend_scalars = if settings_applet_backends::has_backend(page.module) {
        settings_applet_backends::state_scalars(
            &settings_applet_backends::default_roots(),
            page.module,
        )
    } else {
        Vec::new()
    };
    // First backend scalar per native id, indexed once (a linear
    // find per row is rows x scalars on a flooded state file).
    let mut backend_by_native: std::collections::HashMap<&str, &str> =
        std::collections::HashMap::new();
    for (k, v) in backend_scalars.iter().take(8192) {
        backend_by_native.entry(k.as_str()).or_insert(v.as_str());
    }
    // Folded/wrong-typed restrictive overrides merge over the
    // exact-key overlay, so the panel never shows a permissive
    // canonical value that the host-apply rebuild would
    // restrict. Known natives are the rows just rendered.
    let merged: std::collections::HashMap<String, String> =
        collect_module_overrides(cfg, page.module, Some(&rows))
            .into_iter()
            .collect();
    for r in &mut rows {
        if core_dispatch_target(&r.id).is_some() {
            apply_core_overlay(cfg, snap, r);
        } else {
            let native =
                r.id.strip_prefix(&format!("ext.{}.", page.module))
                    .unwrap_or(&r.id)
                    .to_string();
            if let Some(v) = backend_by_native.get(native.as_str()) {
                apply_value(r, v, "backend state");
            }
            apply_override(cfg, r);
            if let Some(v) = merged.get(&native) {
                let exact = cfg.get_string(&override_key(&r.id));
                if exact != Some(v.as_str()) && value_rank(v) == 0 {
                    apply_value(r, v, "restrictive override");
                }
            }
        }
    }
    rows
}

/// Extension rows appended under a core category: a header row per
/// page, then that page's rows.
pub fn category_rows(cat: Category) -> Vec<Row> {
    category_rows_with_snapshot(cat, &settings::Snapshot::default())
}

/// `category_rows` with the caller's real snapshot plumbed
/// into dispatched-row overlays (see
/// `module_rows_with_snapshot`). The GUI passes its probed
/// snapshot; headless callers without one keep the honest
/// bare-snapshot degradation via `category_rows`.
pub fn category_rows_with_snapshot(cat: Category, snap: &settings::Snapshot) -> Vec<Row> {
    category_rows_with(cat, &settings::load_config_file(), snap)
}

/// `category_rows_with_snapshot` with the persisted config
/// injected instead of loaded from disk, so callers that already
/// hold a config (and tests) get the same dispatched-row overlay
/// without touching the settings file.
pub fn category_rows_with(cat: Category, cfg: &Config, snap: &settings::Snapshot) -> Vec<Row> {
    let mut out = Vec::new();
    for page in pages_for_category(cat) {
        out.push(header(page));
        out.extend(module_rows_with_snapshot(page, cfg, snap));
    }
    out
}

fn native_rows(module: &str) -> Vec<Row> {
    match module {
        "accounts" => {
            let s = settings_accounts::AccountsSettings::default();
            let snap = settings_accounts::AccountsSnapshot::default();
            settings_accounts::rows(&s, &snap)
                .into_iter()
                .map(|r| {
                    let kind = match r.kind {
                        settings_accounts::AccountRowKind::Info(v) => RowKind::Info(v),
                        settings_accounts::AccountRowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_accounts::AccountRowKind::Action { enabled } => RowKind::Button {
                            label: if enabled {
                                "Open".into()
                            } else {
                                "Unavailable".into()
                            },
                            danger: false,
                        },
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "devices" => {
            let cfg = settings_devices::DevicesConfig::default();
            let snap = settings_devices::snapshot();
            let pairing = settings_devices::PairingList::default();
            settings_devices::Section::ALL
                .iter()
                .flat_map(|sec| settings_devices::rows(*sec, &cfg, &snap, &pairing))
                .map(|r| {
                    let kind = match r.kind {
                        settings_devices::RowKind::Info(v) => RowKind::Info(v),
                        settings_devices::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_devices::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_devices::RowKind::Action { button } => RowKind::Button {
                            label: button,
                            danger: false,
                        },
                    };
                    row(module, &r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "gaming" => {
            let s = settings_gaming::GamingSettings::default();
            settings_gaming::Section::ALL
                .iter()
                .flat_map(|sec| settings_gaming::rows(*sec, &s))
                .map(|r| {
                    let kind = match r.kind {
                        settings_gaming::RowKind::Info(v) => RowKind::Info(v),
                        settings_gaming::RowKind::Toggle { on } => {
                            RowKind::Toggle { on, locked: false }
                        }
                        settings_gaming::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_gaming::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "multitasking" => {
            let s = settings_multitasking::MultitaskingSettings::default();
            settings_multitasking::Section::ALL
                .iter()
                .flat_map(|sec| settings_multitasking::rows(*sec, &s))
                .map(|r| {
                    let kind = match r.kind {
                        settings_multitasking::RowKind::Info(v) => RowKind::Info(v),
                        settings_multitasking::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_multitasking::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_multitasking::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                    };
                    row(module, &r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "network" => {
            let s = settings_network::NetworkSettings::default();
            let snap = settings_network::snapshot();
            settings_network::Section::ALL
                .iter()
                .flat_map(|sec| settings_network::rows(*sec, &s, &snap))
                .map(|r| {
                    let kind = match r.kind {
                        settings_network::RowKind::Info(v) => RowKind::Info(v),
                        settings_network::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_network::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_network::RowKind::Action { button } => RowKind::Button {
                            label: button,
                            danger: false,
                        },
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "personalization" => {
            let s = settings_personalization::PersonalizationSettings::default();
            let env = settings_personalization::detect_environment();
            settings_personalization::rows(&s, &env)
                .into_iter()
                .map(|r| {
                    let kind = match r.kind {
                        settings_personalization::RowKind::Info(v) => RowKind::Info(v),
                        settings_personalization::RowKind::Toggle { on } => {
                            RowKind::Toggle { on, locked: false }
                        }
                        settings_personalization::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_personalization::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                        settings_personalization::RowKind::Swatch { detail, .. } => {
                            RowKind::Info(detail)
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "power" => {
            let s = settings_power::PowerSettings::default();
            let snap = settings_power::read_power_snapshot(None);
            settings_power::Section::ALL
                .iter()
                .flat_map(|sec| settings_power::rows(*sec, &s, &snap))
                .map(|r| {
                    let kind = match r.kind {
                        settings_power::RowKind::Info(v) => RowKind::Info(v),
                        settings_power::RowKind::Toggle { on } => {
                            RowKind::Toggle { on, locked: false }
                        }
                        settings_power::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_power::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                        // Session actions execute through the
                        // power backend on confirm (restart/
                        // shutdown still need the typed phrase).
                        settings_power::RowKind::SessionAction(a) => RowKind::Button {
                            label: a.label().to_string(),
                            danger: true,
                        },
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "privacy_security" => {
            let s = settings_privacy_security::PrivacySecuritySettings::default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            s.rows(now)
                .into_iter()
                .map(|r| {
                    let kind = match r.kind {
                        settings_privacy_security::RowKind::Info(v) => RowKind::Info(v),
                        settings_privacy_security::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_privacy_security::RowKind::Link { status, .. } => {
                            RowKind::Info(status)
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "sound" => {
            let s = settings_sound::SoundSettings::default();
            s.rows(&[], None)
                .into_iter()
                .map(|r| {
                    let kind = match r.kind {
                        settings_sound::RowKind::Info | settings_sound::RowKind::Link => {
                            RowKind::Info(r.value_label.clone())
                        }
                        settings_sound::RowKind::Toggle => RowKind::Toggle {
                            on: matches!(
                                r.value_label.to_ascii_lowercase().as_str(),
                                "on" | "true" | "yes"
                            ),
                            locked: false,
                        },
                        settings_sound::RowKind::Slider
                        | settings_sound::RowKind::BalanceSlider => {
                            // Strict percent label; NaN/inf/junk
                            // renders an honest 0 frac, never a
                            // NaN fraction into the panel.
                            let n = parse_stepper_value(&r.value_label)
                                .filter(|(_, u)| *u == "%")
                                .map(|(n, _)| n as f32)
                                .filter(|n| n.is_finite())
                                .unwrap_or(0.0);
                            RowKind::Stepper {
                                label: r.value_label.clone(),
                                frac: (n / 100.0).clamp(0.0, 1.0),
                            }
                        }
                        settings_sound::RowKind::Choice => match r.id.as_str() {
                            // Spatial/EQ apply through the DSP
                            // backend on confirm (backend_write_suffix).
                            "sound.spatial" => RowKind::Choice {
                                options: settings_sound::SpatialMode::ALL
                                    .iter()
                                    .map(|m| m.label().to_string())
                                    .collect(),
                                selected: settings_sound::SpatialMode::ALL
                                    .iter()
                                    .position(|m| m.label() == r.value_label)
                                    .unwrap_or(0),
                            },
                            "sound.equalizer" => RowKind::Choice {
                                options: [
                                    "Off",
                                    "Flat",
                                    "Bass boost",
                                    "Treble boost",
                                    "Vocal",
                                    "Loudness",
                                ]
                                .iter()
                                .map(|o| o.to_string())
                                .collect(),
                                selected: 0,
                            },
                            _ => RowKind::Info(r.value_label.clone()),
                        },
                        settings_sound::RowKind::Action => RowKind::Button {
                            label: if r.value_label.is_empty() {
                                "Run".into()
                            } else {
                                r.value_label.clone()
                            },
                            danger: false,
                        },
                    };
                    row(module, &r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "system_update" => {
            let s = settings_system_update::SystemUpdateSettings::default();
            let specs = settings_system_update::read_device_specs();
            settings_system_update::Section::ALL
                .iter()
                .flat_map(|sec| settings_system_update::rows(*sec, &s, &specs))
                .map(|r| {
                    let kind = match r.kind {
                        settings_system_update::RowKind::Info(v) => RowKind::Info(v),
                        settings_system_update::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_system_update::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_system_update::RowKind::Action { label } => RowKind::Button {
                            label,
                            danger: false,
                        },
                        settings_system_update::RowKind::Link { .. } => {
                            RowKind::Info("Open".into())
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        "time_language" => {
            let s = settings_time_language::TimeLanguageSettings::default();
            settings_time_language::Section::ALL
                .iter()
                .flat_map(|sec| settings_time_language::rows(*sec, &s))
                .map(|r| {
                    let kind = match r.kind {
                        settings_time_language::RowKind::Info(v) => RowKind::Info(v),
                        settings_time_language::RowKind::Toggle { on, locked } => {
                            RowKind::Toggle { on, locked }
                        }
                        settings_time_language::RowKind::Choice { options, selected } => {
                            RowKind::Choice { options, selected }
                        }
                        settings_time_language::RowKind::Stepper { label, frac } => {
                            RowKind::Stepper { label, frac }
                        }
                    };
                    row(module, r.id, r.label, r.desc, kind)
                })
                .collect()
        }
        // Modules without a native rows(): render the serialized
        // model defaults (booleans become toggles, the rest info).
        "display" => text_rows(
            module,
            &settings_display::DisplaySettings::default().to_config_string(),
        ),
        "input" => text_rows(
            module,
            &settings_input::InputSettings::default().to_config_text(),
        ),
        "notifications" => text_rows(
            module,
            &settings_notifications::NotificationsSettings::default().to_config_text(),
        ),
        "search" => text_rows(
            module,
            &settings_search::SearchSettings::default().to_text(),
        ),
        "storage" => text_rows(
            module,
            &settings_storage::StorageSettings::defaults_for_home(&settings::home_dir()).to_text(),
        ),
        "accessibility" => accessibility_rows(module),
        "apps" => apps_rows(module),
        "control_applets" => settings_control_applets::icon_view()
            .into_iter()
            .map(|a| {
                // Mapped applets are activatable (deep-link or
                // sibling launch via settings_bundle); unmapped
                // ones stay honest Info rows with the reason.
                // Admin applets and Credential Manager ask for
                // confirmation before opening; the row says so
                // and renders danger-styled, matching the
                // launch plan's requires_confirmation flag.
                let needs_confirmation = a.admin || a.id == "credential-manager";
                let kind = match a.status {
                    settings_control_applets::Status::NotImplemented => {
                        RowKind::Info(a.status.label().to_string())
                    }
                    _ => RowKind::Button {
                        label: if needs_confirmation {
                            "Open\u{2026}".into()
                        } else {
                            "Open".into()
                        },
                        danger: needs_confirmation,
                    },
                };
                row(
                    module,
                    a.id,
                    a.name.to_string(),
                    format!(
                        "{} ({}) - {}{}",
                        a.description,
                        a.windows_ref,
                        a.status.label(),
                        if needs_confirmation {
                            "; administrator applet - asks for confirmation before opening"
                        } else {
                            ""
                        }
                    ),
                    kind,
                )
            })
            .collect(),
        "advanced" => native(module, settings_env::EnvSettings::default().rows()),
        "scheduler" => native(
            module,
            settings_scheduler::SchedulerSettings::default().rows(),
        ),
        "optimize" => native(
            module,
            settings_optimize::OptimizeSettings::default().rows(),
        ),
        "troubleshooting" => native(
            module,
            settings_troubleshoot::TroubleshootSettings::default().rows(),
        ),
        "storage_spaces" => native(
            module,
            settings_storage_spaces::StorageSpacesSettings::default().rows(),
        ),
        "policy" => native(module, settings_policy::PolicySettings::default().rows()),
        "config_editor" => native(
            module,
            settings_config_editor::ConfigEditorSettings::default().rows(),
        ),
        "color" => native(module, settings_color::ColorSettings::default().rows()),
        "fonts" => native(module, settings_fonts::FontsSettings::default().rows()),
        "charmap" => native(module, settings_charmap::CharmapSettings::default().rows()),
        "remote" => native(module, settings_remote::RemoteSettings::default().rows()),
        "power_plans" => native(module, settings_power_plans::PowerPlanSet::default().rows()),
        "phone_modem" => native(
            module,
            settings_phone_modem::PhoneModemSettings::default().rows(),
        ),
        // No probe data reaches the registry render, so the
        // rows say "not probed" instead of rendering a default
        // report's zero counts as if hardware were measured.
        "graphics_diag" => [
            ("graphics.adapters", "Display adapters"),
            ("graphics.sound_devices", "Sound devices"),
            ("graphics.input_devices", "Input devices"),
            ("graphics.total_vram_mb", "Total video memory"),
            ("graphics.problems", "Problems"),
            ("graphics.os_build", "OS build"),
            ("graphics.directx_equivalent", "DirectX equivalent"),
        ]
        .into_iter()
        .map(|(id, label)| {
            row(
                module,
                id,
                label.into(),
                "Not probed: no graphics inventory has been collected on this host".into(),
                RowKind::Info("not probed".into()),
            )
        })
        .collect(),
        "family" => native(module, settings_family::FamilySettings::default().rows()),
        "explorer_options" => native(
            module,
            settings_explorer_options::ExplorerSettings::default().rows(),
        ),
        "speech" => native(module, settings_speech::SpeechSettings::default().rows()),
        _ => Vec::new(),
    }
}

fn humanize(key: &str) -> String {
    let last = key.rsplit('.').next().unwrap_or(key);
    let mut out = String::new();
    for (i, word) in last.split('_').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(f) = chars.next() {
            out.extend(f.to_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

fn text_rows(module: &str, text: &str) -> Vec<Row> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            let value = value.trim().trim_matches('"').to_string();
            if key.is_empty() {
                return None;
            }
            let kind = match value.to_ascii_lowercase().as_str() {
                "true" | "on" | "yes" => RowKind::Toggle {
                    on: true,
                    locked: false,
                },
                "false" | "off" | "no" => RowKind::Toggle {
                    on: false,
                    locked: false,
                },
                _ => RowKind::Info(value),
            };
            Some(row(
                module,
                key,
                humanize(key),
                if is_host_module(module) {
                    "Applies to the host on confirm; partial/refused legs reported".into()
                } else {
                    "Stored preference (model default); asks first".into()
                },
                kind,
            ))
        })
        .collect()
}

fn accessibility_rows(module: &str) -> Vec<Row> {
    // Whole-surface rows from the accessibility model itself, so
    // the page cannot drift from the validated transitions/config
    // keys. Stored overrides overlay these defaults in
    // `module_rows_with`; `build_accessibility` reads the same
    // overrides back through the validated numeric types for the
    // host executor.
    let s = settings_accessibility::AccessibilitySettings::default();
    settings_accessibility::Section::ALL
        .iter()
        .flat_map(|section| settings_accessibility::rows(*section, &s))
        .map(|r| {
            row(
                module,
                r.id,
                r.label.to_string(),
                r.desc,
                match r.kind {
                    settings_accessibility::RowKind::Info(v) => RowKind::Info(v),
                    settings_accessibility::RowKind::Toggle { on, locked } => {
                        RowKind::Toggle { on, locked }
                    }
                    settings_accessibility::RowKind::Choice { options, selected } => {
                        RowKind::Choice { options, selected }
                    }
                    settings_accessibility::RowKind::Stepper { label, frac } => {
                        RowKind::Stepper { label, frac }
                    }
                },
            )
        })
        .collect()
}
fn apps_rows(module: &str) -> Vec<Row> {
    use crate::settings_bundle::{chrome, Chrome, Lang};
    let s = settings_apps::AppsSettings::default();
    let cfg = settings::load_config_file();
    let lang = Lang::from_id(cfg.get_string("time.language").unwrap_or("en-us"));
    // Uninstall picker: installed apps discovered from the
    // filesystem (Flatpak roots on Linux, WinGet Packages on
    // Windows; no spawn while rendering) through the same entry
    // point the confirmed executor re-checks. The choice is
    // stored as an override; the danger button below is the
    // confirmation gate and system packages stay protected.
    let os = settings_personalization::OsKind::current();
    let home = settings::home_dir();
    let discovered = settings_apps::discover_uninstallable_apps(
        os,
        &home,
        &settings_apps::local_app_data_dir(&home),
    );
    let uninstall_choice = if discovered.is_empty() {
        row(
            module,
            "uninstall.target",
            "Uninstall an app".into(),
            match os {
                settings_personalization::OsKind::Windows => {
                    "No winget packages found on this host; system packages are never uninstalled by Crabby"
                }
                settings_personalization::OsKind::MacOs => {
                    "Unavailable on macOS: bundle removal is not an operation Crabby fakes"
                }
                _ => {
                    "No Flatpak apps found on this host; system packages are never uninstalled by Crabby"
                }
            }
            .into(),
            RowKind::Info("None found".into()),
        )
    } else {
        row(
            module,
            "uninstall.target",
            "Uninstall an app".into(),
            match os {
                settings_personalization::OsKind::Windows => {
                    "Pick an installed winget package, then confirm below. Protected system packages refuse; user data is kept."
                }
                _ => {
                    "Pick an installed Flatpak app, then confirm below. User data is kept."
                }
            }
            .into(),
            RowKind::Choice {
                options: discovered
                    .iter()
                    .take(4096)
                    .filter(|a| a.id.len() <= 512)
                    .map(|a| a.id.clone())
                    .collect(),
                selected: 0,
            },
        )
    };
    vec![
        row(
            module,
            "agent.enabled",
            "Agent app actions".into(),
            "Stored preference; agent actions stay confirmation-gated".into(),
            RowKind::Toggle {
                on: s.agent.enabled,
                locked: false,
            },
        ),
        row(
            module,
            "defaults",
            "Default apps by type".into(),
            "Core Default Apps choices; applied to the host by the button above".into(),
            RowKind::Info("Core page".into()),
        ),
        row(
            module,
            "host.apply_startup",
            chrome(Chrome::ApplyStartupToHost, lang).to_string(),
            "Writes login startup entries to the host (Windows Run key; Linux autostart files and macOS Login Items refuse by name)".into(),
            RowKind::Button {
                label: "Apply".into(),
                danger: false,
            },
        ),
        row(
            module,
            "startup",
            "Startup apps".into(),
            "Login startup entries from the autostart snapshot".into(),
            RowKind::Info("Snapshot".into()),
        ),
        uninstall_choice,
        row(
            module,
            "uninstall.run",
            chrome(Chrome::UninstallSelectedApp, lang).to_string(),
            "Runs the package manager uninstall for the picked app (flatpak --user / winget). System apps are protected; app data is kept.".into(),
            RowKind::Button {
                label: "Uninstall".into(),
                danger: true,
            },
        ),
        row(
            module,
            "features",
            "Optional features".into(),
            "Optional feature toggles (model)".into(),
            RowKind::Info("Model".into()),
        ),
        row(
            module,
            "permissions",
            "App permissions".into(),
            "Per-app permission grants (model)".into(),
            RowKind::Info("Model".into()),
        ),
    ]
}

// ---------- search + deep-links ----------

#[derive(Clone, PartialEq)]
pub struct SearchHit {
    pub category: Category,
    pub row: Row,
    pub score: u32,
}

/// Bounded Debug: a forged row's label/desc/id never echoes
/// unbounded (or credential-shaped) through a hit.
impl std::fmt::Debug for SearchHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchHit")
            .field("category", &self.category)
            .field("row_id", &render_bounded(&self.row.id))
            .field("label", &render_bounded(&self.row.label))
            .field("score", &self.score)
            .finish()
    }
}

/// Ranked search over `(category, row)` pairs from every page.
/// Multi-token AND matching with accent/case folding, page
/// keywords/synonyms, and translated category labels, so
/// "energia bateria", "wifi dns" and "pantalla" all land.
/// Per token: label prefix > label substring > keyword/desc/id >
/// category. Header rows are excluded.
pub fn search(query: &str, all: &[(Category, Row)]) -> Vec<SearchHit> {
    use crate::settings_bundle::{category_label, fold, Lang};
    // Bounded: an agent-supplied query must not turn into an
    // unbounded per-row token loop.
    // Dedupe before the cap (proof19): 16 copies of one
    // token must not crowd out a distinct AND token, and
    // more than 16 distinct tokens is refused rather than
    // silently truncated into a broader search.
    // Tokenize the raw query and fold per token: folding the
    // whole query first allocated the full (uncapped) query
    // before the 4096-token cap applied. `fold` is per-char
    // and never creates or removes whitespace, so raw tokens
    // fold to exactly the old folded-query tokens; a token
    // that folds away entirely (combining marks only) is
    // skipped without consuming a cap slot, as before.
    // Folding is chunked with an output bound: a token whose
    // folded form exceeds 1024 chars cannot match any field
    // (label/desc/id fold from 512 chars; keywords and
    // category labels are short statics), so the AND search
    // is empty — the same result, without allocating the
    // hostile token.
    // Aggregate query budget, judged before tokenizing: past
    // this the search is refused (empty), never truncated into
    // a broader one. Far above any real query, including the
    // combining-mark flood case in the tests.
    if query.len() > 262_144 {
        return Vec::new();
    }
    fn fold_token(raw: &str) -> Option<String> {
        use crate::settings_bundle::fold;
        // A single token past this cannot match a capped field
        // even if most of it folds away; refuse before chunking.
        if raw.len() > 8192 {
            return None;
        }
        let mut out = String::new();
        let mut chars = raw.chars();
        loop {
            let chunk: String = chars.by_ref().take(256).collect();
            if chunk.is_empty() {
                break;
            }
            out.push_str(&fold(&chunk));
            if out.chars().count() > 1024 {
                return None;
            }
        }
        Some(out)
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut seen_tokens = 0usize;
    for raw in query.split_whitespace() {
        if seen_tokens >= 4096 {
            break;
        }
        let Some(token) = fold_token(raw) else {
            return Vec::new();
        };
        if token.is_empty() {
            continue;
        }
        seen_tokens += 1;
        if !tokens.contains(&token) {
            tokens.push(token);
            if tokens.len() > 16 {
                return Vec::new();
            }
        }
    }
    if tokens.is_empty() {
        return Vec::new();
    }
    // Bounded scan: the row set is caller-supplied, so a
    // hostile or corrupt corpus must not turn one keystroke
    // into unbounded folding. The real registry is ~1k rows;
    // 16k is far above it. Per-field folding is likewise
    // capped (labels/descriptions past 512 chars cannot be
    // matched on their tail — an honest limit, not a silent
    // full-text claim).
    fn fold_capped(s: &str) -> String {
        fold(&s.chars().take(512).collect::<String>())
    }
    // Category labels (16 categories x languages) and module
    // keywords are row-invariant: fold them once per search,
    // not once per row (this runs per draw frame).
    let cat_labels: [String; 16] = Category::ALL.map(|cat| {
        Lang::ALL
            .iter()
            .map(|l| fold(category_label(cat, *l)))
            .collect::<Vec<_>>()
            .join(" ")
    });
    let mut keywords_cache: std::collections::HashMap<&str, String> =
        std::collections::HashMap::new();
    let mut hits: Vec<SearchHit> = Vec::new();
    for (cat, r) in all.iter().take(16_384) {
        // Field-size judgement before folding, cloning into a
        // hit, or sorting on the label: a forged flood row is
        // not a registry row and never enters the result set.
        if r.id.len() > 8192 || r.label.len() > 8192 || r.desc.len() > 8192 {
            continue;
        }
        if r.id.ends_with(".__header") {
            continue;
        }
        let label = fold_capped(&r.label);
        let desc = fold_capped(&r.desc);
        let id = fold_capped(&r.id);
        let module =
            r.id.strip_prefix("ext.")
                .and_then(|rest| rest.split('.').next());
        let keywords: &str = match module {
            Some(module) => keywords_cache.entry(module).or_insert_with(|| {
                page_for_module(module)
                    .map(|p| fold(p.keywords))
                    .unwrap_or_default()
            }),
            None => "",
        };
        let cat_index = Category::ALL.iter().position(|c| c == cat).unwrap_or(0);
        let cat_labels = &cat_labels[cat_index];
        let mut total = 0u32;
        let mut matched = true;
        for tok in &tokens {
            let score = if label.starts_with(tok.as_str()) {
                100
            } else if label.contains(tok.as_str()) {
                60
            } else if keywords
                .split_whitespace()
                .any(|k| k.starts_with(tok.as_str()))
            {
                45
            } else if desc.contains(tok.as_str()) || id.contains(tok.as_str()) {
                30
            } else if cat_labels.contains(tok.as_str()) {
                10
            } else {
                matched = false;
                break;
            };
            total += score;
        }
        if matched {
            hits.push(SearchHit {
                category: *cat,
                row: r.clone(),
                score: total,
            });
        }
    }
    // Deterministic even for duplicate labels/ids in a
    // caller-supplied corpus: score, label, category, id.
    hits.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.row.label.cmp(&b.row.label))
            .then(a.category.label().cmp(b.category.label()))
            .then(a.row.id.cmp(&b.row.id))
    });
    hits
}

/// Deep-link for a row: `settings://<category-slug>/<row-id>`,
/// the spelling agent search emits and
/// [`crate::settings_deeplink::parse_settings_deeplink`]
/// accepts. The slug is the canonical one from
/// [`crate::settings_deeplink::category_slug`] (the same table
/// `--open-settings` resolves), never re-derived from the
/// display label, so the two parsers cannot drift apart.
pub fn deep_link(cat: Category, row_id: &str) -> String {
    // Serializer judgement: only an identity-shaped row id is
    // emitted. A forged id (control/Cf/whitespace/`/`/`?`/`#`
    // smuggling, flood) degrades to the honest page link,
    // never an injected or unbounded link. Benign ids —
    // including colon startup ids — emit exactly.
    let valid = row_id.len() <= 128
        && !row_id.is_empty()
        && row_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        && !row_id.starts_with(['.', ':'])
        && !row_id.ends_with(['.', ':'])
        && !row_id.contains("..")
        && !row_id.contains("::");
    if valid {
        format!(
            "settings://{}/{row_id}",
            crate::settings_deeplink::category_slug(cat)
        )
    } else {
        format!(
            "settings://{}",
            crate::settings_deeplink::category_slug(cat)
        )
    }
}

/// Parse a settings deep link in any emitted spelling
/// (`settings://cat/row`, `crabby-settings://cat/row`,
/// ext-module slugs, core page ids, bare ext row ids, colon
/// row ids) via the one deeplink parser, returning the host
/// category and row id. A bare non-ext row id keeps the old
/// contract: category `None`, caller resolves it.
pub fn parse_deep_link(link: &str) -> Option<(Option<Category>, String)> {
    // No trim grant: the deeplink parser refuses padded links,
    // and this wrapper must not sanitize padding (space, NBSP,
    // BOM, ZWSP, other Cf/invisible) away before it judges.
    // Length is judged before any scan; the parser's own cap
    // is 256 chars and a bare row id caps at 128.
    if link.is_empty() || link.len() > 1024 {
        return None;
    }
    if link.chars().any(|c| {
        c.is_whitespace() || c.is_control() || crate::settings_deeplink::is_invisible_char(c)
    }) {
        return None;
    }
    let text = link;
    match crate::settings_deeplink::parse_settings_deeplink(text) {
        Ok(parsed) => Some((
            Some(parsed.category),
            parsed.row.unwrap_or_else(|| parsed.slug.to_string()),
        )),
        Err(_) => {
            // Bare row id with no page head (`display.brightness`,
            // `startup.entry:foo.desktop`): not a deeplink page,
            // but a row the caller can resolve by search.
            // Hostile bare ids (`..`, `a..b`, `%2e%2e`,
            // `@evil`, over-long) are refused, never guessed:
            // a row id is only matched against the registry
            // by the caller, never used as a path.
            let valid_bare = text.len() <= 128
                && !text.contains('/')
                && !text.contains("://")
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
                && !text.starts_with(['.', ':'])
                && !text.ends_with(['.', ':'])
                && !text.contains("..")
                && !text.contains("::");
            if valid_bare {
                Some((None, text.to_string()))
            } else {
                None
            }
        }
    }
}

/// Category owning an extension row id, if registered.
pub fn category_for_ext_id(id: &str) -> Option<Category> {
    if !valid_ext_id(id) {
        return None;
    }
    let module = id.strip_prefix("ext.")?.split('.').next()?;
    page_for_module(module).map(|p| p.category)
}

// ---------- ext -> core backend dispatch (LEAP 3) ----------

/// Writable core row ids an extension row may duplicate. Kept in
/// sync with `settings::category_setting_ids` plus the writable
/// rows outside that reset list (`notifications.dnd`,
/// `sound.muted`, default-app dynamic choices); a test asserts
/// every id here is a real core row.
pub const WRITABLE_CORE_IDS: &[&str] = &[
    "display.brightness",
    "display.scale",
    "display.night_light",
    "display.resolution",
    "display.orientation",
    "sound.volume",
    "sound.muted",
    "sound.system_sounds",
    "notifications.dnd",
    "network.wifi",
    "network.airplane",
    "network.metered",
    "power.plan",
    "power.battery_saver",
    "power.screen_off",
    "power.sleep",
    "power.lid_action",
    "storage.sense",
    "storage.cleanup_schedule",
    "bluetooth.enabled",
    "bluetooth.discoverable",
    "bluetooth.auto_connect",
    "printers.default",
    "printers.duplex",
    "printers.color",
    "default_apps.browser",
    "default_apps.mail",
    "default_apps.files",
    "default_apps.terminal",
    "personalization.theme",
    "personalization.accent",
    "personalization.wallpaper",
    "personalization.density_preset",
    "personalization.ui_scale",
    "personalization.padding",
    "personalization.icon_scale",
    "personalization.radius",
    "personalization.taskbar_size",
    "personalization.sidebar_size",
    "personalization.taskbar_clock",
    "gaming.game_mode",
    "gaming.fps_overlay",
    "gaming.capture",
    "gaming.capture_quality",
    "accounts.auto_login",
    "accounts.lock_after",
    "accounts.require_password_on_wake",
    "time.timezone",
    "time.language",
    "time.keyboard_layout",
    "time.time_format",
    "time.date_format",
    "time.first_day",
    "update.channel",
    "update.auto",
    "privacy.location",
    "privacy.microphone",
    "privacy.camera",
    "privacy.activity_history",
    "privacy.nearby_discoverable",
    "privacy.agent_access",
    "accessibility.text_scale",
    "accessibility.high_contrast",
    "accessibility.reduce_motion",
    "accessibility.large_cursor",
    "accessibility.sticky_keys",
    "accessibility.screen_reader",
];

/// Extension rows whose native id names the same preference as a
/// core row under a different spelling. Only exact semantic
/// duplicates belong here; near-misses stay stored preferences.
const CORE_ALIASES: &[(&str, &str)] = &[
    ("ext.display.night_light.enabled", "display.night_light"),
    ("ext.storage.storage_sense.enabled", "storage.sense"),
    (
        "ext.accessibility.vision.reduce_motion",
        "accessibility.reduce_motion",
    ),
    (
        "ext.accessibility.mobility.sticky_keys",
        "accessibility.sticky_keys",
    ),
    (
        "ext.personalization.personalization.effects.reduce_motion",
        "accessibility.reduce_motion",
    ),
];

/// If this extension row duplicates a core setting, the core id
/// whose real backend (and persisted value) it shares. Such rows
/// are no longer stored-only: reads show the core value and
/// confirmed writes go through the core apply + backend effect,
/// exactly like the core row itself.
pub fn core_dispatch_target(ext_id: &str) -> Option<&'static str> {
    if !valid_ext_id(ext_id) {
        return None;
    }
    if let Some((_, core)) = CORE_ALIASES.iter().find(|(ext, _)| *ext == ext_id) {
        return Some(core);
    }
    let native = ext_id.strip_prefix("ext.")?.split_once('.')?.1;
    WRITABLE_CORE_IDS.iter().copied().find(|id| *id == native)
}

/// Current core value for a dispatched row, in the override value
/// spelling (`on`/`off`, option label, `NN%`), read from the
/// persisted core settings. `None` when the core row kind cannot
/// be represented (caller keeps the model default).
fn core_value(core_id: &str, cfg: &Config, snap: &settings::Snapshot) -> Option<String> {
    let core_settings = settings::Settings::from_config(cfg);
    for cat in Category::ALL {
        for row in settings::rows(cat, &core_settings, snap) {
            if row.id == core_id {
                return match row.kind {
                    RowKind::Toggle { on, .. } => Some(if on { "on".into() } else { "off".into() }),
                    RowKind::Choice { options, selected } => {
                        options.get(selected).filter(|o| o.len() <= 8192).cloned()
                    }
                    RowKind::Stepper { label, .. } if label.len() <= 64 => Some(label),
                    _ => None,
                };
            }
        }
    }
    None
}

/// Overlay the live core value onto a dispatched extension row so
/// the panel never shows a stale model default for a setting the
/// core page already changed. Choice rows whose option spellings
/// differ from the core row's are left alone (no coercion).
fn apply_core_overlay(cfg: &Config, snap: &settings::Snapshot, r: &mut Row) {
    let Some(core_id) = core_dispatch_target(&r.id) else {
        return;
    };
    let Some(value) = core_value(core_id, cfg, snap) else {
        return;
    };
    let applied = match &mut r.kind {
        RowKind::Toggle { on, .. } => match value.as_str() {
            "on" => {
                *on = true;
                true
            }
            "off" => {
                *on = false;
                true
            }
            _ => false,
        },
        RowKind::Choice { options, selected } => {
            // Exact spelling, or a folded spelling selecting
            // only a restrictive option (never a permissive
            // grant on a respelling).
            let pos = options
                .iter()
                .take(4096)
                .position(|o| o == &value)
                .or_else(|| {
                    if value_rank(&value) != 0 {
                        return None;
                    }
                    let fv = fold_identity(&value);
                    options
                        .iter()
                        .take(4096)
                        .position(|o| value_rank(o) == 0 && fold_identity(o) == fv)
                });
            match pos {
                Some(i) => {
                    *selected = i;
                    true
                }
                None => false,
            }
        }
        RowKind::Stepper { label, frac } => match parse_stepper_value(&value) {
            Some((n, "%")) if (0..=100).contains(&n) => {
                *label = format!("{n}%");
                *frac = n as f32 / 100.0;
                true
            }
            _ => false,
        },
        _ => false,
    };
    if applied && r.desc.len() <= 4096 && !r.desc.contains("core backend") {
        r.desc = format!("{} (shares the {core_id} core backend)", r.desc);
    }
}

/// Execute the shell effect of a dispatched core write with the
/// same honest suffixes the GUI core path and AgentApi use.
/// Caller has already confirmation-gated the write.
fn dispatch_effect_suffix(
    effect: settings::Effect,
    core_id: &str,
    s: &settings::Settings,
) -> String {
    use crate::settings_backends as backends;
    use crate::settings_backends_platform as pb;
    let platform = crate::settings_display::Platform::current();
    let caps = || pb::ToolCaps::probe(&backends::path_dirs());
    // Personalization/DND/display core rows apply through their
    // module executors (host theme/accent/wallpaper, notification
    // daemon DND, Win/mac display mode+scale) on top of the core
    // shell effect.
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(15),
    };
    match core_id {
        "personalization.theme" => {
            let theme = settings_personalization::ThemeMode::parse(&s.theme)
                .unwrap_or(settings_personalization::ThemeMode::Glass);
            return format!(
                " (backend: {})",
                settings_personalization::apply_theme_with(
                    &runner,
                    settings_personalization::OsKind::current(),
                    theme,
                )
                .message
            );
        }
        "personalization.accent" => {
            if let Some(accent) =
                settings_personalization::Accent::parse_config(&s.accent.to_ascii_lowercase())
            {
                return format!(
                    " (backend: {})",
                    settings_personalization::apply_accent_with(
                        &runner,
                        settings_personalization::OsKind::current(),
                        accent,
                    )
                    .message
                );
            }
        }
        "personalization.wallpaper" => {
            let mut wp = settings_personalization::WallpaperSettings::default();
            wp.source = settings_personalization::WallpaperSource::Builtin(s.wallpaper.clone());
            let env = settings_personalization::detect_environment();
            return format!(
                " (backend: {})",
                settings_personalization::apply_wallpaper_with(
                    &runner,
                    env.os,
                    env.desktop.as_deref(),
                    &wp,
                )
                .message
            );
        }
        "notifications.dnd" => {
            return format!(
                " (backend: {})",
                settings_notifications::set_do_not_disturb_with(
                    &runner,
                    platform,
                    s.do_not_disturb,
                )
                .message
            );
        }
        "display.resolution" | "display.orientation" | "display.scale"
            if platform != crate::settings_display::Platform::Linux =>
        {
            let resolution = settings_display::Resolution::parse(&s.display_resolution)
                .unwrap_or(settings_display::Resolution::new(1920, 1080));
            let mut monitor = settings_display::MonitorSettings::new(
                settings_display::MonitorId::new("primary"),
                settings_display::DisplayMode::new(
                    resolution,
                    settings_display::RefreshRate::from_hz(60),
                ),
            );
            monitor.primary = true;
            monitor.scale = settings_display::Scale::new(s.display_scale_pct);
            monitor.orientation = settings_display::Orientation::from_name(&s.display_orientation)
                .unwrap_or(settings_display::Orientation::Landscape);
            let outcome = if core_id == "display.scale" {
                settings_display::apply_display_scale_with(&runner, platform, monitor.scale)
            } else {
                settings_display::apply_display_mode_with(&runner, platform, &monitor)
            };
            return format!(" (backend: {})", outcome.message);
        }
        _ => {}
    }
    match effect {
        settings::Effect::None | settings::Effect::Theme => String::new(),
        settings::Effect::Volume => {
            let plan = pb::plan_volume_for(platform, &caps(), s.volume_pct, s.muted);
            settings::backend_plan_suffix(platform, core_id, &plan, true)
        }
        settings::Effect::Brightness => {
            if platform == crate::settings_display::Platform::Linux {
                backends::apply_brightness(
                    std::path::Path::new("/sys/class/backlight"),
                    s.brightness_pct,
                )
                .suffix()
            } else {
                let plan = pb::plan_brightness_for(platform, &caps(), s.brightness_pct);
                settings::backend_plan_suffix(platform, core_id, &plan, true)
            }
        }
        settings::Effect::PowerPlan => {
            if settings::apply_power_plan(&s.power_plan) {
                " (governor applied)".into()
            } else {
                " (stored; governor needs admin)".into()
            }
        }
        settings::Effect::DoNotDisturb => {
            " (backend: notification daemon DND applied above)".into()
        }
        settings::Effect::Wifi => settings::wifi_backend_suffix(s.wifi, true),
        settings::Effect::Bluetooth => {
            let plan = pb::plan_bluetooth_for(platform, &caps(), s.bluetooth_enabled);
            settings::backend_plan_suffix(platform, core_id, &plan, true)
        }
        settings::Effect::Airplane => {
            let plan = pb::plan_airplane_for(platform, &caps(), s.airplane_mode);
            settings::backend_plan_suffix(platform, core_id, &plan, true)
        }
        settings::Effect::DisplayMode => {
            let snap = settings::snapshot();
            if settings::apply_display_mode(&snap, s) {
                " (applied via xrandr)".into()
            } else {
                " (stored; xrandr unavailable)".into()
            }
        }
        settings::Effect::SystemPlan => {
            let snap = settings::snapshot();
            settings::system_plan_suffix(&snap, s, core_id, true)
        }
        settings::Effect::HostSurface => settings::core_host_suffix(s, core_id),
    }
}

/// Confirmed write to a dispatched extension row: translate the
/// interaction onto the core setting, persist it, run the core
/// backend effect, and report honestly. The ext override is not
/// written — the core value is the single source of truth.
fn apply_dispatched_write(
    row: &Row,
    core_id: &str,
    action: Action,
    choice_value: Option<&str>,
) -> Result<String, String> {
    let mut s = settings::Settings::load();
    let (effect, mut status) = match (&row.kind, action) {
        (RowKind::Toggle { on, locked }, Action::Toggle) => {
            if *locked {
                return Err(format!("{} is locked", render_bounded(&row.label)));
            }
            // Toggle only when the core value differs from the
            // desired state, so a stale ext row cannot flip the
            // core setting the wrong way.
            let cfg = settings::load_config_file();
            let current_on =
                core_value(core_id, &cfg, &settings::snapshot()).as_deref() == Some("on");
            if current_on == !on {
                (
                    settings::Effect::None,
                    format!(
                        "{} already {}",
                        render_bounded(&row.label),
                        if *on { "off" } else { "on" }
                    ),
                )
            } else {
                settings::apply(&mut s, core_id, Action::Toggle)
            }
        }
        (RowKind::Choice { options, .. }, Action::Choice(j)) => {
            let value = match choice_value {
                Some(v) => {
                    if v.len() > 8192
                        || !options.iter().take(4096).any(|o| o.len() <= 8192 && o == v)
                    {
                        return Err(format!(
                            "invalid choice {v:?} for {}",
                            render_bounded(&row.label),
                            v = crate::core::bounded_echo(&v)
                        ));
                    }
                    v.to_string()
                }
                None => options
                    .get(j)
                    .cloned()
                    .ok_or_else(|| "invalid choice".to_string())?,
            };
            if settings::is_dynamic_choice(core_id) {
                let status = settings::apply_choice_value(&mut s, core_id, &value);
                if status.is_empty() || status.starts_with("Unknown") {
                    return Err(format!(
                        "{value:?} is not valid for {core_id}",
                        value = crate::core::bounded_echo(&value)
                    ));
                }
                let snap = settings::snapshot();
                let suffix = settings::dynamic_backend_status(&snap, &s, core_id, &value);
                s.save().map_err(|e| e.to_string())?;
                let _ = crate::settings_bundle::record_history(&row.id, &value);
                return Ok(format!("{status}{suffix} (via {core_id})"));
            }
            // Static choice: match the ext option spelling against
            // the core row's options; no match = honest refusal,
            // never a guessed index.
            let snap = settings::Snapshot::default();
            let core_options = Category::ALL
                .iter()
                .flat_map(|cat| settings::rows(*cat, &s, &snap))
                .find(|r| r.id == core_id)
                .and_then(|r| match r.kind {
                    RowKind::Choice { options, .. } => Some(options),
                    _ => None,
                })
                .ok_or_else(|| format!("{core_id} is not a choice setting"))?;
            let index = core_options
                .iter()
                .position(|o| {
                    o.eq_ignore_ascii_case(&value)
                        || o.replace(' ', "-").eq_ignore_ascii_case(&value)
                })
                .ok_or_else(|| {
                    format!(
                        "{} has no equivalent in {core_id}: {}",
                        render_bounded(&value),
                        crate::core::bounded_echo_join(core_options.iter(), ", ")
                    )
                })?;
            settings::apply(&mut s, core_id, Action::Choice(index))
        }
        (RowKind::Stepper { label, .. }, Action::Step(d)) => {
            let n: i64 = parse_stepper_value(label)
                .filter(|(_, unit)| *unit == "%")
                .map(|(n, _)| n)
                .ok_or_else(|| {
                    format!("{} is not a percent stepper", render_bounded(&row.label))
                })?;
            let pct = n.saturating_add((d as i64).saturating_mul(5)).clamp(0, 100) as u8;
            let effect = settings::set_stepper_value(&mut s, core_id, pct)
                .ok_or_else(|| format!("{core_id} is not a stepper setting"))?;
            (effect, format!("{}: {pct}%", render_bounded(&row.label)))
        }
        _ => return Err(format!("{} is read-only", render_bounded(&row.label))),
    };
    status.push_str(&dispatch_effect_suffix(effect, core_id, &s));
    s.save().map_err(|e| e.to_string())?;
    let _ = crate::settings_bundle::record_history(&row.id, &status);
    Ok(format!("{status} (via {core_id})"))
}

// ---------- host-executor wiring (shell-next9) ----------
//
// The eight surfaces that gained host executors in shell-next8
// (input, accessibility, time & language, multitasking, privacy,
// search, storage, apps) are wired into this registry so every
// confirmed GUI write — and the explicit "Apply to host now"
// button at the top of each page — reconstructs the surface model
// from the persisted overrides (plus core Settings values where
// the core page owns the same preference) and runs the executor.
// The nine round-2 non-applet pages (accounts, devices, display,
// gaming, notifications, personalization, power, sound,
// system_update) joined them through
// `settings_applet_backends::non_applet_host_outcome`, which
// reconstructs each page model the same way and fails closed on
// corrupt overrides. The status line carries the executor's own
// Applied / Partial / Refused / Unavailable outcome with per-leg
// reasons; a stored override is never reported as applied when
// the host leg failed.

/// Modules whose confirmed writes apply to the host: the eight
/// round-1 surfaces plus the nine round-2 non-applet pages
/// (`settings_applet_backends::NON_APPLET_HOST_EXECUTOR_MODULES`).
pub const HOST_MODULES: &[&str] = &[
    "input",
    "accessibility",
    "time_language",
    "multitasking",
    "privacy_security",
    "search",
    "storage",
    "apps",
    "accounts",
    "devices",
    "display",
    "gaming",
    "notifications",
    "personalization",
    "power",
    "sound",
    "system_update",
];

pub fn is_host_module(module: &str) -> bool {
    HOST_MODULES.contains(&module)
}

/// Row id of the explicit apply button on a host page.
pub fn host_apply_row_id(module: &str) -> String {
    format!("ext.{module}.host.apply")
}

fn is_host_button_id(id: &str) -> bool {
    matches!(
        id,
        "ext.input.host.apply"
            | "ext.accessibility.host.apply"
            | "ext.time_language.host.apply"
            | "ext.multitasking.host.apply"
            | "ext.privacy_security.host.apply"
            | "ext.search.host.apply"
            | "ext.storage.host.apply"
            | "ext.storage.host.cleanup_now"
            | "ext.apps.host.apply_defaults"
            | "ext.apps.host.apply_startup"
            | "ext.apps.uninstall.run"
            | "ext.accounts.host.apply"
            | "ext.devices.host.apply"
            | "ext.display.host.apply"
            | "ext.gaming.host.apply"
            | "ext.notifications.host.apply"
            | "ext.personalization.host.apply"
            | "ext.power.host.apply"
            | "ext.sound.host.apply"
            | "ext.system_update.host.apply"
    )
}

/// Flatten string leaves under a dotted prefix. `Config::keys`
/// is top-level only and dotted writes nest, so override
/// collection must walk the table tree. Bounded aggregate:
/// entry count, total cloned bytes, depth, and per-key/value
/// length are all judged before cloning, so a flooded config
/// tree cannot turn one flatten into unbounded allocation.
/// (A restrictive leaf past the aggregate budget is dropped,
/// not granted a different value; the budget is far above any
/// real settings file.)
pub fn flatten_config_strings(cfg: &Config, prefix: &str) -> Vec<(String, String)> {
    const MAX_ENTRIES: usize = 32_768;
    const MAX_BYTES: usize = 4 * 1024 * 1024;
    const MAX_DEPTH: usize = 16;
    if prefix.len() > MAX_EXT_ID_BYTES || !prefix.split('.').all(valid_id_segment) {
        return Vec::new();
    }
    fn walk(
        table: &std::collections::BTreeMap<String, ConfigValue>,
        path: &str,
        depth: usize,
        out: &mut Vec<(String, String)>,
        bytes: &mut usize,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        for (k, v) in table {
            if out.len() >= MAX_ENTRIES || *bytes >= MAX_BYTES {
                return;
            }
            if k.len() > 128 {
                continue;
            }
            let child = format!("{path}.{k}");
            if child.len() > 512 {
                continue;
            }
            match v {
                ConfigValue::String(s) => {
                    if s.len() > 65_536 {
                        continue;
                    }
                    *bytes = bytes.saturating_add(child.len() + s.len());
                    out.push((child, s.clone()));
                }
                ConfigValue::Table(t) => walk(t, &child, depth + 1, out, bytes),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    let mut bytes = 0usize;
    if let Some(table) = cfg.get(prefix).and_then(ConfigValue::as_table) {
        walk(table, prefix, 0, &mut out, &mut bytes);
    }
    out
}

/// Persisted overrides for one module as (native id, value).
fn module_overrides(cfg: &Config, module: &str) -> Vec<(String, String)> {
    collect_module_overrides(cfg, module, None)
}

/// Override collection with the folded/wrong-typed judgement:
/// exact canonical keys pass through; a folded spelling of a
/// known native (case/fullwidth/Cf/separator/leet/accent, at
/// the `ext`, module, or native level) may only restrict —
/// merged most-restrictive against the canonical entry in both
/// orders, and dropped when it would grant. Wrong-typed
/// restrictive leaves (`false`, `0`) restrict; wrong-typed
/// permissive leaves (`true`, `1` on a toggle) never grant.
/// Duplicate entries merge by restrictiveness rank, then by
/// numeric magnitude for steppers. Scanning is linear in the
/// (parser-capped) config tree; clones are bounded per entry
/// and in aggregate, and known natives are never crowded out
/// by an unknown-key flood.
fn collect_module_overrides(
    cfg: &Config,
    module: &str,
    known_rows: Option<&[Row]>,
) -> Vec<(String, String)> {
    use std::collections::{BTreeMap, HashMap};
    if page_for_module(module).is_none() {
        return Vec::new();
    }
    // Known natives and their kind class, from the caller's
    // rendered rows or a fresh render (host-apply path).
    let rendered;
    let rows: &[Row] = match known_rows {
        Some(r) => r,
        None => {
            rendered = native_rows(module);
            &rendered
        }
    };
    #[derive(Clone, Copy, PartialEq)]
    enum KindClass {
        Toggle,
        Choice,
        Stepper,
        Other,
    }
    let prefix = format!("ext.{module}.");
    let mut known: HashMap<String, KindClass> = HashMap::new();
    for r in rows.iter().take(8192) {
        if let Some(native) = r.id.strip_prefix(&prefix) {
            if native.len() <= 192 {
                known.entry(native.to_string()).or_insert(match r.kind {
                    RowKind::Toggle { .. } => KindClass::Toggle,
                    RowKind::Choice { .. } => KindClass::Choice,
                    RowKind::Stepper { .. } => KindClass::Stepper,
                    _ => KindClass::Other,
                });
            }
        }
    }
    let mut known_folded: HashMap<String, String> = HashMap::new();
    for native in known.keys() {
        if let Some(f) = fold_identity(native) {
            known_folded.entry(f).or_insert_with(|| native.clone());
        }
    }

    struct Entry {
        value: String,
        rank: u8,
        exact: bool,
        numeric: Option<i64>,
    }
    let mut merged: BTreeMap<String, Entry> = BTreeMap::new();
    let mut unknown_targets = 0usize;
    let mut cloned_bytes = 0usize;
    const MAX_UNKNOWN: usize = 4096;
    const MAX_CLONED_BYTES: usize = 4 * 1024 * 1024;

    // One leaf: judge identity, then value, then merge.
    let mut consider = |segments: &[String],
                        canonical_path: bool,
                        leaf: &ConfigValue,
                        merged: &mut BTreeMap<String, Entry>| {
        let joined = segments.join(".");
        if joined.len() > 256 {
            return;
        }
        let folded_match = fold_identity(&joined).and_then(|f| known_folded.get(&f).cloned());
        let (target, exact) = match &folded_match {
            Some(k) if *k != joined => (k.clone(), false),
            _ if canonical_path
                && segments.iter().all(|s| {
                    valid_id_segment(s)
                        && s.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                        })
                }) =>
            {
                (joined.clone(), true)
            }
            _ => {
                // Non-canonical unknown spelling: reconstruct
                // the folded spelling (case/fullwidth/invisible
                // judged away, separators kept) so a legacy
                // restrictive key still lands; it is a variant
                // and may only restrict.
                let target = segments
                    .iter()
                    .map(|seg| {
                        seg.chars()
                            .filter_map(|c| {
                                let c = match c {
                                    '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0)?,
                                    _ => c,
                                };
                                if c.is_control() || crate::settings_deeplink::is_invisible_char(c)
                                {
                                    None
                                } else {
                                    Some(c.to_ascii_lowercase())
                                }
                            })
                            .collect::<String>()
                    })
                    .collect::<Vec<_>>()
                    .join(".");
                if target.is_empty() || !target.split('.').all(valid_id_segment) {
                    return;
                }
                (target, false)
            }
        };
        // Apply buttons / uninstall picker are actions, not
        // model preferences, in any spelling.
        if target.starts_with("host.") || target == "uninstall.target" {
            return;
        }
        let kind = known.get(&target).copied().unwrap_or(KindClass::Other);
        // Value judgement. `None` drops the leaf entirely.
        let judged: Option<(String, u8, Option<i64>)> = match leaf {
            ConfigValue::String(s) => {
                if s.len() > 8192 {
                    return;
                }
                let rank = value_rank(s);
                let numeric = parse_stepper_number(s);
                if exact {
                    Some((s.clone(), rank, numeric))
                } else if rank == 0 {
                    // Normalize a folded restrictive token to
                    // its canonical spelling so downstream
                    // parsers judge it, not the respelling.
                    let value = if numeric.is_some() {
                        s.clone()
                    } else if judge_bool(s) == Some(false) {
                        "off".to_string()
                    } else if let Some(f) = fold_identity(s) {
                        f
                    } else {
                        return;
                    };
                    Some((value, 0, numeric))
                } else if numeric.is_some() && kind == KindClass::Stepper {
                    // Variant numeric: kept only to merge
                    // most-restrictive against a canonical
                    // entry; dropped if it stands alone below.
                    Some((s.clone(), 1, numeric))
                } else {
                    return; // folded spelling never grants
                }
            }
            ConfigValue::Bool(false) => Some(("off".to_string(), 0, None)),
            ConfigValue::Bool(true) => return, // wrong-typed grant
            ConfigValue::Integer(n) => match kind {
                KindClass::Stepper => Some((n.to_string(), value_rank(&n.to_string()), Some(*n))),
                _ if *n == 0 => Some(("off".to_string(), 0, None)),
                _ => return,
            },
            ConfigValue::Float(f) if *f == 0.0 => match kind {
                KindClass::Stepper => Some(("0".to_string(), 0, Some(0))),
                _ => Some(("off".to_string(), 0, None)),
            },
            _ => return,
        };
        let Some((value, rank, numeric)) = judged else {
            return;
        };
        if cloned_bytes.saturating_add(value.len()) > MAX_CLONED_BYTES {
            return;
        }
        let is_known = known.contains_key(&target);
        match merged.get_mut(&target) {
            Some(existing) => {
                let new_wins = match (existing.numeric, numeric) {
                    (Some(a), Some(b)) if a != b => b < a,
                    _ if rank != existing.rank => rank < existing.rank,
                    _ => exact && !existing.exact,
                };
                if new_wins {
                    cloned_bytes = cloned_bytes.saturating_add(value.len());
                    *existing = Entry {
                        value,
                        rank,
                        exact,
                        numeric,
                    };
                } else if exact {
                    existing.exact = true;
                }
            }
            None => {
                if !is_known && unknown_targets >= MAX_UNKNOWN {
                    return;
                }
                if !is_known {
                    unknown_targets += 1;
                }
                cloned_bytes = cloned_bytes.saturating_add(value.len());
                merged.insert(
                    target,
                    Entry {
                        value,
                        rank,
                        exact,
                        numeric,
                    },
                );
            }
        }
    };

    fn walk_leaves(
        table: &std::collections::BTreeMap<String, ConfigValue>,
        segments: &mut Vec<String>,
        canonical_path: bool,
        depth: usize,
        consider: &mut dyn FnMut(
            &[String],
            bool,
            &ConfigValue,
            &mut std::collections::BTreeMap<String, Entry>,
        ),
        merged: &mut std::collections::BTreeMap<String, Entry>,
    ) {
        if depth > 12 {
            return;
        }
        for (k, v) in table {
            if k.len() > 128 {
                continue;
            }
            segments.push(k.clone());
            match v {
                ConfigValue::Table(t) => {
                    walk_leaves(t, segments, canonical_path, depth + 1, consider, merged)
                }
                leaf => consider(segments, canonical_path, leaf, merged),
            }
            segments.pop();
        }
    }

    // `ext` and module levels are judged folded too: `EXT`,
    // fullwidth, or Cf-joined spellings of the module table
    // are variants of the same overrides.
    for top_key in cfg.keys() {
        if top_key.len() > 64 || fold_identity(top_key).as_deref() != Some("ext") {
            continue;
        }
        let Some(ext_table) = cfg.get(top_key).and_then(ConfigValue::as_table) else {
            continue;
        };
        for (module_key, module_value) in ext_table {
            if module_key.len() > 64
                || fold_identity(module_key).as_deref() != fold_identity(module).as_deref()
            {
                continue;
            }
            let Some(table) = module_value.as_table() else {
                continue;
            };
            let canonical_path = top_key == "ext" && module_key == module;
            let mut segments = Vec::new();
            walk_leaves(
                table,
                &mut segments,
                canonical_path,
                0,
                &mut consider,
                &mut merged,
            );
        }
    }

    merged
        .into_iter()
        // A variant standing alone may only restrict.
        .filter(|(_, e)| e.exact || e.rank == 0)
        .map(|(native, e)| (native, e.value))
        .collect()
}

/// Overlay `key=value` overrides onto a model's serialized
/// defaults (text-form modules: row ids are config keys).
/// Serializer judgement: keys are identities (valid segments,
/// or a folded spelling of a default key that may only
/// restrict), values carry no control/invisible material and
/// are length-bounded before cloning, boolean/numeric lines
/// translate only judged values, and a restrictive duplicate
/// is never overwritten by a later permissive one. The output
/// reparses as exactly the lines judged here — no injected
/// second setting.
fn text_overlay(default_text: &str, overrides: &[(String, String)]) -> String {
    let mut lines: Vec<String> = default_text.lines().map(|l| l.to_string()).collect();
    if overrides.is_empty() {
        // Nothing will consult the index; do not build it.
        return lines.join("\n");
    }
    // First line index per key, built once and extended on
    // append: overrides come from the settings file with no
    // key-count cap, and each one used to scan (and split)
    // every line twice, so unknown-key overrides made the
    // overlay quadratic. First matching line is still the one
    // translated against and replaced; later duplicate default
    // lines stay untouched. A folded index sits beside it so a
    // folded-spelling override is judged against the canonical
    // line it imitates, never appended as a second key.
    let mut first_line: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut folded_line: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for (i, line) in lines.iter().enumerate() {
        if let Some((k, _)) = line.split_once('=') {
            let k = k.trim();
            if k.len() <= 256 && k.split('.').all(valid_id_segment) {
                first_line.entry(k.to_string()).or_insert(i);
                if let Some(f) = fold_identity(k) {
                    folded_line.entry(f).or_insert(i);
                }
            }
        }
    }
    // Restrictiveness already applied per line: a later
    // permissive duplicate never overwrites a restrictive one,
    // in either order. Equal-rank duplicates keep the historic
    // last-wins behaviour.
    let mut applied_rank: std::collections::HashMap<usize, u8> = std::collections::HashMap::new();
    for (key, value) in overrides {
        // Judged on length and identity before any clone: an
        // override is one key=value line (proof19), and a
        // newline/control/invisible in key or value would
        // smuggle a second setting past the confirmed row.
        if key.len() > 256
            || value.len() > 8192
            || value
                .chars()
                .any(|c| c.is_control() || crate::settings_deeplink::is_invisible_char(c))
        {
            continue;
        }
        let exact_slot = first_line.get(key.as_str()).copied();
        let (slot, canonical_key, folded_variant) = match exact_slot {
            Some(i) => (Some(i), key.clone(), false),
            None => {
                let folded_slot = fold_identity(key).and_then(|f| folded_line.get(&f).copied());
                match folded_slot {
                    Some(i) => {
                        // Folded spelling: only a restrictive
                        // value may land on the canonical line.
                        if value_rank(value) != 0 {
                            continue;
                        }
                        let canonical = lines[i]
                            .split_once('=')
                            .map(|(k, _)| k.trim().to_string())
                            .unwrap_or_else(|| key.clone());
                        (Some(i), canonical, true)
                    }
                    None => {
                        if !key.split('.').all(valid_id_segment) {
                            continue;
                        }
                        (None, key.clone(), false)
                    }
                }
            }
        };
        let rank = value_rank(value);
        if let Some(i) = slot {
            if applied_rank.get(&i).is_some_and(|r| *r == 0 && rank > 0) {
                continue;
            }
        }
        // Override spellings (on/off, NN%) translate against the
        // model line they replace: boolean lines take judged
        // true/false (folded restrictive restricts, folded
        // permissive never grants), numeric lines take the
        // strict bare number. Unjudged values for a typed line
        // are dropped, leaving the model default, rather than
        // passed through for a parser to coerce.
        let default =
            slot.and_then(|i| lines[i].split_once('=').map(|(_, v)| v.trim().to_string()));
        let value = match &default {
            Some(default) if matches!(default.as_str(), "true" | "false") => {
                match judge_bool(value) {
                    Some(true) => "true".to_string(),
                    Some(false) => "false".to_string(),
                    None => continue,
                }
            }
            Some(default) if default.parse::<i64>().is_ok() => match parse_stepper_value(value) {
                Some((n, "" | "%")) => n.to_string(),
                _ => continue,
            },
            // Choice overrides store the row's option label
            // ("Top left"); model text stores the slug
            // ("top_left" / "top-left"). Slugify against the
            // default line's own separator convention. A folded
            // variant already judged restrictive above; its
            // normalized token is what lands.
            Some(default)
                if !default.is_empty()
                    && default.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')
                    })
                    && !value.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')
                    }) =>
            {
                if folded_variant {
                    match fold_identity(value) {
                        Some(f) => f,
                        None => continue,
                    }
                } else {
                    let sep = if default.contains('_') { '_' } else { '-' };
                    value
                        .trim()
                        .to_ascii_lowercase()
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { sep })
                        .collect::<String>()
                        .trim_matches(sep)
                        .to_string()
                }
            }
            _ => {
                if folded_variant {
                    match fold_identity(value) {
                        Some(f) => f,
                        None => continue,
                    }
                } else {
                    value.clone()
                }
            }
        };
        let new_line = format!("{canonical_key}={value}");
        match slot {
            Some(i) => {
                lines[i] = new_line;
                applied_rank.insert(i, rank);
            }
            None => {
                first_line.insert(canonical_key.clone(), lines.len());
                if let Some(f) = fold_identity(&canonical_key) {
                    folded_line.entry(f).or_insert(lines.len());
                }
                applied_rank.insert(lines.len(), rank);
                lines.push(new_line);
            }
        }
    }
    lines.join("\n")
}

fn override_bool(overrides: &[(String, String)], native: &str) -> Option<bool> {
    // Most-restrictive across duplicates, both orders: a
    // restrictive entry anywhere wins over a permissive one.
    let mut result = None;
    for (k, v) in overrides.iter().take(8192) {
        if k == native {
            if let Some(b) = judge_bool(v) {
                if !b {
                    return Some(false);
                }
                result = Some(true);
            }
        }
    }
    result
}

/// Replay stored overrides through a module's native `apply`
/// (toggle flips only when the stored value differs from the
/// model default; choices replay by option index; percent
/// steppers replay in native step sizes via `stepper_spec`).
/// Duplicates merge most-restrictive before replay in both
/// orders (a second toggle entry never flips the first back),
/// out-of-range or wrong-unit stepper values are refused
/// rather than clamped, and every judgement is bounded.
fn replay_overrides<F>(rows: &[Row], overrides: &[(String, String)], mut apply: F)
where
    F: FnMut(&str, Action),
{
    if overrides.is_empty() {
        // Nothing will consult the index; do not build it.
        return;
    }
    // First row per id, indexed once: overrides are uncapped
    // settings-file keys, so a linear row scan per override
    // was overrides x rows. First match wins, as `find` did.
    let mut row_by_id: std::collections::HashMap<&str, &Row> = std::collections::HashMap::new();
    for row in rows.iter().take(8192) {
        if row.id.len() <= 256 {
            row_by_id.entry(row.id.as_str()).or_insert(row);
        }
    }
    // Merge duplicates most-restrictive before any apply, so
    // replay order cannot grant what a duplicate restricts.
    let mut merged: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (native, value) in overrides.iter().take(16_384) {
        if native.len() > 256 || value.len() > 8192 {
            continue;
        }
        match merged.get(native.as_str()) {
            Some(existing) => {
                let new_wins = match (parse_stepper_number(existing), parse_stepper_number(value)) {
                    (Some(a), Some(b)) if a != b => b < a,
                    _ => value_rank(value) < value_rank(existing),
                };
                if new_wins {
                    merged.insert(native.as_str(), value.as_str());
                }
            }
            None => {
                merged.insert(native.as_str(), value.as_str());
            }
        }
    }
    for (native, value) in merged {
        let Some(row) = row_by_id.get(native).copied() else {
            continue;
        };
        match &row.kind {
            RowKind::Toggle { on, locked } => {
                if *locked {
                    continue;
                }
                if judge_bool(value) == Some(!on) {
                    apply(native, Action::Toggle);
                }
            }
            RowKind::Choice { options, .. } => {
                // Exact option, or a folded spelling selecting
                // only a restrictive option.
                let pos = options
                    .iter()
                    .take(4096)
                    .position(|o| o.len() <= 8192 && o == value)
                    .or_else(|| {
                        if value_rank(value) != 0 {
                            return None;
                        }
                        let fv = fold_identity(value);
                        options.iter().take(4096).position(|o| {
                            o.len() <= 8192 && value_rank(o) == 0 && fold_identity(o) == fv
                        })
                    });
                if let Some(i) = pos {
                    apply(native, Action::Choice(i));
                }
            }
            RowKind::Stepper { label, .. } => {
                // Native step size from the spec table: replaying
                // a 600 ms hover delay in 5-unit steps (the old
                // percent assumption) landed nowhere near it, and
                // non-percent values never replayed at all. A
                // stored value outside the spec range or with a
                // foreign unit is refused, never clamped into a
                // different setting; arithmetic is i128 so a
                // forged label cannot overflow the delta.
                if let (Some(spec), Some((cur, _)), Some((want, unit))) = (
                    stepper_spec(native, label),
                    parse_stepper_value(label),
                    parse_stepper_value(value),
                ) {
                    if !(spec.min..=spec.max).contains(&want)
                        || !(spec.min..=spec.max).contains(&cur)
                        || !(unit.is_empty() || unit == spec.unit)
                    {
                        continue;
                    }
                    let delta = want as i128 - cur as i128;
                    let step = spec.step as i128;
                    if step <= 0 {
                        continue;
                    }
                    // Round to nearest native step, ties away
                    // from zero, without float.
                    let steps = if delta >= 0 {
                        (delta + step / 2) / step
                    } else {
                        (delta - step / 2) / step
                    };
                    if steps != 0 {
                        if let Ok(steps) = i32::try_from(steps) {
                            apply(native, Action::Step(steps));
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// Core-page boolean overlay judgement: a real bool stands; a
/// wrong-typed restrictive spelling (string `off`/`OFF`/`0ff`,
/// integer 0) restricts; a wrong-typed permissive spelling
/// never grants over the extension model. `None` = no overlay.
fn core_bool(cfg: &Config, key: &str) -> Option<bool> {
    if let Some(b) = cfg.get_bool(key) {
        return Some(b);
    }
    if let Some(s) = cfg.get_string(key) {
        return match judge_bool(s) {
            Some(false) => Some(false),
            _ => None,
        };
    }
    match cfg.get_int(key) {
        Some(0) => Some(false),
        _ => None,
    }
}

pub fn build_input(cfg: &Config) -> settings_input::InputSettings {
    let text = text_overlay(
        &settings_input::InputSettings::default().to_config_text(),
        &module_overrides(cfg, "input"),
    );
    settings_input::InputSettings::from_config_text(&text).0
}

pub fn build_accessibility(cfg: &Config) -> settings_accessibility::AccessibilitySettings {
    let overrides = module_overrides(cfg, "accessibility");
    let mut s = settings_accessibility::AccessibilitySettings::default();
    let set = |native: &str, slot: &mut bool| {
        if let Some(v) = override_bool(&overrides, native) {
            *slot = v;
        }
    };
    set("vision.bold_text", &mut s.vision.bold_text);
    set("vision.reduce_motion", &mut s.vision.reduce_motion);
    set(
        "vision.reduce_transparency",
        &mut s.vision.reduce_transparency,
    );
    // Toggle ids carry `.enabled` so they can coexist with their
    // sub-rows in the nested config (a bare `vision.magnifier`
    // string would be clobbered by `vision.magnifier.zoom_pct`);
    // the bare spellings are still read for stored overrides
    // written before the rename.
    set("vision.magnifier", &mut s.vision.magnifier.enabled);
    set("vision.magnifier.enabled", &mut s.vision.magnifier.enabled);
    set("vision.narrator", &mut s.vision.narrator.enabled);
    set("vision.narrator.enabled", &mut s.vision.narrator.enabled);
    set("vision.color_filter", &mut s.vision.color_filter.enabled);
    set(
        "vision.color_filter.enabled",
        &mut s.vision.color_filter.enabled,
    );
    set("hearing.captions", &mut s.hearing.captions.enabled);
    set("hearing.captions.enabled", &mut s.hearing.captions.enabled);
    set(
        "hearing.live_captions",
        &mut s.hearing.captions.live_captions,
    );
    set("hearing.mono_audio", &mut s.hearing.mono_audio);
    set("hearing.visual_alerts", &mut s.hearing.visual_alerts);
    set("mobility.sticky_keys", &mut s.mobility.sticky_keys.enabled);
    set(
        "mobility.on_screen_keyboard",
        &mut s.mobility.on_screen_keyboard,
    );
    set("hearing.flash_for_alerts", &mut s.hearing.flash_for_alerts);
    set(
        "mobility.filter_keys.enabled",
        &mut s.mobility.filter_keys.enabled,
    );
    set(
        "mobility.mouse_keys.enabled",
        &mut s.mobility.mouse_keys.enabled,
    );
    set(
        "mobility.voice_control.enabled",
        &mut s.mobility.voice_control.enabled,
    );
    set(
        "mobility.dwell_click.enabled",
        &mut s.mobility.dwell_click.enabled,
    );
    set("agent.enabled", &mut s.agent.enabled);
    set(
        "agent.allow_background_actions",
        &mut s.agent.allow_background_actions,
    );
    // Choice overrides: the model's own spellings apply, plus a
    // folded restrictive spelling normalized to its canonical
    // token (`ASK` -> `ask`); a folded permissive spelling
    // (`ALLOW`) never grants. Duplicates merge most-restrictive.
    let choice = |native: &str| {
        let mut best: Option<&String> = None;
        for (k, v) in overrides.iter().take(8192) {
            if k == native && v.len() <= 8192 {
                if best.is_none_or(|b| value_rank(v) < value_rank(b)) {
                    best = Some(v);
                }
            }
        }
        best.map(|v| {
            if value_rank(v) == 0 && parse_stepper_number(v).is_none() {
                fold_identity(v).unwrap_or_else(|| v.clone())
            } else {
                v.clone()
            }
        })
    };
    if let Some(v) = choice("vision.contrast_mode") {
        if let Some(mode) = settings_accessibility::ContrastMode::parse(&v) {
            s.vision.contrast_mode = mode;
        }
    }
    if let Some(v) = choice("vision.magnifier.mode") {
        if let Some(mode) = settings_accessibility::MagnifierMode::parse(&v) {
            s.vision.magnifier.mode = mode;
        }
    }
    if let Some(v) = choice("vision.narrator.verbosity") {
        if let Some(x) = settings_accessibility::NarratorVerbosity::parse(&v) {
            s.vision.narrator.verbosity = x;
        }
    }
    if let Some(v) = choice("vision.color_filter.kind") {
        if let Some(x) = settings_accessibility::ColorFilterKind::parse(&v) {
            s.vision.color_filter.kind = x;
        }
    }
    if let Some(v) = choice("hearing.captions.position") {
        if let Some(x) = settings_accessibility::CaptionPosition::parse(&v) {
            s.hearing.captions.position = x;
        }
    }
    if let Some(v) = choice("agent.default_permission") {
        if let Some(x) = settings_accessibility::Permission::parse(&v) {
            s.agent.default_permission = x;
        }
    }
    // Stepper overrides go through the validated numeric types: an
    // out-of-range or off-step stored value is ignored (the model
    // default stands), never clamped into a different setting.
    macro_rules! set_stepper {
        ($native:expr, $ty:ty, $slot:expr) => {
            if let Some(v) = choice($native) {
                // Strict value, unit must match the native id's
                // own unit suffix (`50 ms` never lands on a
                // `_pct` field); bare numbers stand.
                if let Some((n, unit)) = parse_stepper_value(&v) {
                    let unit_ok = unit.is_empty()
                        || ($native.ends_with("_pct") && unit == "%")
                        || ($native.ends_with("_px") && unit == "px")
                        || ($native.ends_with("_ms") && unit == "ms")
                        || ($native.ends_with("_minutes") && unit == "min")
                        || ($native.ends_with("_days") && unit == "days")
                        || ($native.ends_with("_per_sec") && unit == "/s");
                    if unit_ok {
                        if let Some(valid) = <$ty>::try_new(n) {
                            $slot = valid.get() as _;
                        }
                    }
                }
            }
        };
    }
    use settings_accessibility as a11y;
    set_stepper!(
        "vision.text_scale_pct",
        a11y::TextScalePct,
        s.vision.text_scale_pct
    );
    set_stepper!(
        "vision.text_spacing_pct",
        a11y::TextSpacingPct,
        s.vision.text_spacing_pct
    );
    set_stepper!(
        "vision.cursor_size_px",
        a11y::CursorSizePx,
        s.vision.cursor_size_px
    );
    set_stepper!(
        "vision.focus_indicator_px",
        a11y::FocusIndicatorPx,
        s.vision.focus_indicator_px
    );
    set_stepper!(
        "vision.magnifier.zoom_pct",
        a11y::MagnifierZoomPct,
        s.vision.magnifier.zoom_pct
    );
    set_stepper!(
        "vision.narrator.rate_wpm",
        a11y::NarratorRateWpm,
        s.vision.narrator.rate_wpm
    );
    set_stepper!(
        "vision.narrator.pitch_pct",
        a11y::NarratorPitchPct,
        s.vision.narrator.pitch_pct
    );
    set_stepper!(
        "vision.narrator.volume_pct",
        a11y::VolumePct,
        s.vision.narrator.volume_pct
    );
    set_stepper!(
        "vision.color_filter.intensity_pct",
        a11y::ColorFilterIntensityPct,
        s.vision.color_filter.intensity_pct
    );
    set_stepper!(
        "hearing.captions.font_scale_pct",
        a11y::CaptionFontScalePct,
        s.hearing.captions.font_scale_pct
    );
    set_stepper!(
        "hearing.captions.background_opacity_pct",
        a11y::CaptionOpacityPct,
        s.hearing.captions.background_opacity_pct
    );
    set_stepper!(
        "hearing.audio_balance_pct",
        a11y::AudioBalancePct,
        s.hearing.audio_balance_pct
    );
    set_stepper!(
        "mobility.filter_keys.slow_keys_delay_ms",
        a11y::FilterDelayMs,
        s.mobility.filter_keys.slow_keys_delay_ms
    );
    set_stepper!(
        "mobility.filter_keys.bounce_keys_delay_ms",
        a11y::FilterDelayMs,
        s.mobility.filter_keys.bounce_keys_delay_ms
    );
    set_stepper!(
        "mobility.filter_keys.repeat_delay_ms",
        a11y::FilterDelayMs,
        s.mobility.filter_keys.repeat_delay_ms
    );
    set_stepper!(
        "mobility.filter_keys.repeat_rate_per_sec",
        a11y::RepeatRatePerSec,
        s.mobility.filter_keys.repeat_rate_per_sec
    );
    set_stepper!(
        "mobility.mouse_keys.max_speed_px_per_sec",
        a11y::MouseKeysSpeedPxPerSec,
        s.mobility.mouse_keys.max_speed_px_per_sec
    );
    set_stepper!(
        "mobility.mouse_keys.acceleration_ms",
        a11y::MouseKeysAccelMs,
        s.mobility.mouse_keys.acceleration_ms
    );
    set_stepper!(
        "mobility.dwell_click.dwell_time_ms",
        a11y::DwellTimeMs,
        s.mobility.dwell_click.dwell_time_ms
    );
    set_stepper!(
        "mobility.dwell_click.movement_tolerance_px",
        a11y::DwellTolerancePx,
        s.mobility.dwell_click.movement_tolerance_px
    );
    set_stepper!(
        "agent.session_timeout_minutes",
        a11y::SessionTimeoutMin,
        s.agent.session_timeout_minutes
    );
    set_stepper!(
        "agent.audit.retention_days",
        a11y::AuditRetentionDays,
        s.agent.audit.retention_days
    );
    // Core Accessibility page owns these preferences; when the
    // core keys exist they win over the advanced-page defaults.
    let core = settings::Settings::from_config(cfg);
    if cfg.get_int("accessibility.text_scale_pct").is_some()
        || cfg.get_int("appearance.text_scale_pct").is_some()
    {
        // The core override goes through the validated type like
        // every other stepper: an off-step or out-of-range stored
        // value is ignored, never assigned unchecked.
        if let Some(valid) =
            settings_accessibility::TextScalePct::try_new(core.text_scale_pct as i64)
        {
            s.vision.text_scale_pct = valid.get() as u16;
        }
    }
    // Wrong-typed restrictive core spellings restrict here too
    // (`core_bool`); a junk core value never overwrites the
    // extension model with a core default.
    if let Some(high) = core_bool(cfg, "accessibility.high_contrast") {
        s.vision.contrast_mode = if high {
            settings_accessibility::ContrastMode::High
        } else {
            settings_accessibility::ContrastMode::Off
        };
    }
    if let Some(v) = core_bool(cfg, "accessibility.reduce_motion") {
        s.vision.reduce_motion = v;
    }
    if core_bool(cfg, "accessibility.large_cursor") == Some(true) {
        s.vision.cursor_size_px = s.vision.cursor_size_px.max(48);
    }
    if let Some(v) = core_bool(cfg, "accessibility.sticky_keys") {
        s.mobility.sticky_keys.enabled = v;
    }
    if let Some(v) = core_bool(cfg, "accessibility.screen_reader") {
        s.vision.narrator.enabled = v;
    }
    // Fail closed on the whole built model. Per-field overrides
    // can combine into states the transition layer would refuse
    // (flash without visual alerts, magnifier at 100%, mono with
    // a balance, live captions without captions, filter keys with
    // every delay 0, agent access with a default-Allow policy
    // stored without confirmation). Repair in the restrictive
    // direction driven by validate()'s own errors; if a state
    // cannot be repaired that way, fall back to defaults rather
    // than handing the host executor an invalid model.
    if s.agent.enabled && s.agent.default_permission == settings_accessibility::Permission::Allow {
        s.agent.default_permission = settings_accessibility::Permission::Ask;
    }
    for _ in 0..16 {
        let Err(errors) = s.validate() else {
            return s;
        };
        let mut repaired = false;
        for e in &errors {
            repaired |= repair_accessibility_field(&mut s, e.field, e.code);
        }
        if !repaired {
            return settings_accessibility::AccessibilitySettings::default();
        }
    }
    if s.validate().is_err() {
        return settings_accessibility::AccessibilitySettings::default();
    }
    s
}

/// One restrictive repair for a validation error on the registry
/// rebuild path. Returns false when the field has no safe
/// restrictive repair, so the caller falls back to defaults.
fn repair_accessibility_field(
    s: &mut settings_accessibility::AccessibilitySettings,
    field: &str,
    code: &str,
) -> bool {
    match field {
        "accessibility.vision.magnifier.zoom_pct" => {
            s.vision.magnifier.enabled = false;
            if code != "no_op" {
                s.vision.magnifier.zoom_pct = 200;
            }
        }
        "accessibility.vision.narrator.volume_pct" => {
            s.vision.narrator.enabled = false;
            if code != "no_op" {
                s.vision.narrator.volume_pct = 80;
            }
        }
        "accessibility.vision.narrator.voice_id" => {
            s.vision.narrator.voice_id = "default".into();
        }
        "accessibility.vision.color_filter.intensity_pct" => {
            s.vision.color_filter.enabled = false;
            if code != "no_op" {
                s.vision.color_filter.intensity_pct = 100;
            }
        }
        "accessibility.vision.custom_foreground" | "accessibility.vision.custom_link" => {
            s.vision.contrast_mode = settings_accessibility::ContrastMode::Off;
        }
        "accessibility.hearing.captions.live_captions" => {
            s.hearing.captions.live_captions = false;
        }
        "accessibility.hearing.captions.foreground" => {
            s.hearing.captions.enabled = false;
            s.hearing.captions.live_captions = false;
        }
        "accessibility.hearing.captions.language" => {
            s.hearing.captions.language = "en".into();
        }
        "accessibility.hearing.audio_balance_pct" => {
            s.hearing.audio_balance_pct = 0;
        }
        "accessibility.hearing.flash_for_alerts" => {
            s.hearing.flash_for_alerts = false;
        }
        "accessibility.mobility.filter_keys" => {
            s.mobility.filter_keys.enabled = false;
        }
        "accessibility.mobility.voice_control.language" => {
            s.mobility.voice_control.language = "en".into();
        }
        "accessibility.mobility.voice_control.wake_phrase" => {
            s.mobility.voice_control.wake_phrase.clear();
            s.mobility.voice_control.require_wake_phrase = false;
        }
        "accessibility.mobility.voice_control.confirm_destructive_commands" => {
            s.mobility.voice_control.allow_destructive_commands = false;
            s.mobility.voice_control.confirm_destructive_commands = true;
        }
        "accessibility.agent.audit.enabled" => {
            s.agent.audit.enabled = true;
        }
        "accessibility.agent.audit.retention_days" => {
            s.agent.audit.retention_days = 90;
        }
        "accessibility.agent.audit.max_entries" => {
            s.agent.audit.max_entries = 10_000;
        }
        "accessibility.agent.audit.redact_sensitive_content" => {
            s.agent.default_permission = settings_accessibility::Permission::Ask;
            s.agent.audit.redact_sensitive_content = true;
        }
        "accessibility.agent.session_timeout_minutes" => {
            if code == "background_session_too_long" {
                s.agent.allow_background_actions = false;
            } else {
                s.agent.session_timeout_minutes = 30;
            }
        }
        "accessibility.agent.grants" => {
            s.agent.grants.clear();
        }
        _ => return false,
    }
    true
}

fn build_time_language(cfg: &Config) -> settings_time_language::TimeLanguageSettings {
    let mut s = settings_time_language::TimeLanguageSettings::default();
    let rows: Vec<Row> = settings_time_language::Section::ALL
        .iter()
        .flat_map(|sec| settings_time_language::rows(*sec, &s))
        .map(|r| Row {
            id: r.id.to_string(),
            label: r.label,
            desc: r.desc,
            kind: match r.kind {
                settings_time_language::RowKind::Info(v) => RowKind::Info(v),
                settings_time_language::RowKind::Toggle { on, locked } => {
                    RowKind::Toggle { on, locked }
                }
                settings_time_language::RowKind::Choice { options, selected } => {
                    RowKind::Choice { options, selected }
                }
                settings_time_language::RowKind::Stepper { label, frac } => {
                    RowKind::Stepper { label, frac }
                }
            },
        })
        .collect();
    let mut audit = settings_time_language::AuditLog::new();
    replay_overrides(
        &rows,
        &module_overrides(cfg, "time_language"),
        |id, action| {
            let native = match action {
                Action::Toggle => settings_time_language::Action::Toggle,
                Action::Choice(i) => settings_time_language::Action::Choice(i),
                Action::Step(d) => settings_time_language::Action::Step(d),
                Action::Press => return,
            };
            settings_time_language::apply(
                &mut s,
                id,
                native,
                settings_time_language::Actor::User,
                true,
                0,
                &mut audit,
            );
        },
    );
    // Core Time & Language page owns zone/language/layout/format,
    // judged on the raw core value: a junk or padded core
    // spelling never overwrites the replayed model with a core
    // default, and no else-branch coerces it to H24/Monday.
    if let Some(z) = cfg.get_string("time.timezone") {
        if settings_time_language::valid_timezone(z) {
            s.time.timezone = z.to_string();
        }
    }
    if let Some(layout) = cfg.get_string("time.keyboard_layout") {
        // Exact identity token, and the core pick-list must
        // agree it is a real layout (no default substitution).
        let core = settings::Settings::from_config(cfg);
        if layout.len() <= 32
            && layout.split('-').all(valid_id_segment)
            && core.keyboard_layout == layout
        {
            s.keyboard.layouts = vec![layout.to_string()];
            s.keyboard.active_layout = 0;
        }
    }
    match cfg.get_string("time.time_format") {
        Some("12h") => s.time.hour_cycle = settings_time_language::HourCycle::H12,
        Some("24h") => s.time.hour_cycle = settings_time_language::HourCycle::H24,
        _ => {}
    }
    match cfg.get_string("time.first_day") {
        Some("sunday") => s.time.first_weekday = settings_time_language::Weekday::Sunday,
        Some("monday") => s.time.first_weekday = settings_time_language::Weekday::Monday,
        _ => {}
    }
    s
}

fn build_multitasking(cfg: &Config) -> settings_multitasking::MultitaskingSettings {
    let mut s = settings_multitasking::MultitaskingSettings::default();
    let rows: Vec<Row> = settings_multitasking::Section::ALL
        .iter()
        .flat_map(|sec| settings_multitasking::rows(*sec, &s))
        .map(|r| Row {
            id: r.id,
            label: r.label,
            desc: r.desc,
            kind: match r.kind {
                settings_multitasking::RowKind::Info(v) => RowKind::Info(v),
                settings_multitasking::RowKind::Toggle { on, locked } => {
                    RowKind::Toggle { on, locked }
                }
                settings_multitasking::RowKind::Choice { options, selected } => {
                    RowKind::Choice { options, selected }
                }
                settings_multitasking::RowKind::Stepper { label, frac } => {
                    RowKind::Stepper { label, frac }
                }
            },
        })
        .collect();
    replay_overrides(
        &rows,
        &module_overrides(cfg, "multitasking"),
        |id, action| {
            let native = match action {
                Action::Toggle => settings_multitasking::Action::Toggle,
                Action::Choice(i) => settings_multitasking::Action::Choice(i),
                Action::Step(d) => settings_multitasking::Action::Step(d),
                Action::Press => return,
            };
            settings_multitasking::apply(&mut s, id, native);
        },
    );
    s
}

fn build_privacy(cfg: &Config) -> settings_privacy_security::PrivacySecuritySettings {
    let mut s = settings_privacy_security::PrivacySecuritySettings::default();
    let rows: Vec<Row> = s
        .rows(0)
        .into_iter()
        .map(|r| Row {
            id: r.id.to_string(),
            label: r.label,
            desc: r.desc,
            kind: match r.kind {
                settings_privacy_security::RowKind::Info(v) => RowKind::Info(v),
                settings_privacy_security::RowKind::Toggle { on, locked } => {
                    RowKind::Toggle { on, locked }
                }
                settings_privacy_security::RowKind::Link { status, .. } => RowKind::Info(status),
            },
        })
        .collect();
    replay_overrides(
        &rows,
        &module_overrides(cfg, "privacy_security"),
        |id, action| {
            if action == Action::Toggle {
                s.apply_toggle(id);
            }
        },
    );
    // Core Privacy / Users pages own these preferences, judged
    // raw: wrong-typed restrictive spellings restrict, junk
    // never overwrites with a core default.
    if let Some(v) = core_bool(cfg, "privacy.camera") {
        s.camera = v;
    }
    if let Some(v) = core_bool(cfg, "privacy.microphone") {
        s.microphone = v;
    }
    if let Some(v) = core_bool(cfg, "privacy.location") {
        s.location = v;
    }
    if let Some(v) = core_bool(cfg, "privacy.activity_history") {
        s.activity.enabled = v;
    }
    // Only a core-listed lock interval overlays; an out-of-list
    // or wrong-typed value keeps the replayed model value
    // rather than a substituted default.
    if let Some(mins) = cfg.get_int("accounts.lock_after_min") {
        if [0, 1, 5, 15, 30].contains(&mins) {
            s.auto_lock_minutes = mins as u16;
        }
    }
    if let Some(v) = core_bool(cfg, "accounts.require_password_on_wake") {
        s.require_password_on_wake = v;
    }
    s
}

/// Live Search settings (ext.search overrides over defaults),
/// for hosts that must honour history/private-mode policy.
pub fn search_settings(cfg: &Config) -> settings_search::SearchSettings {
    build_search(cfg)
}

fn build_search(cfg: &Config) -> settings_search::SearchSettings {
    let text = text_overlay(
        &settings_search::SearchSettings::default().to_text(),
        &module_overrides(cfg, "search"),
    );
    settings_search::SearchSettings::parse(&text)
}

fn build_storage(cfg: &Config) -> settings_storage::StorageSettings {
    let home = settings::home_dir();
    let text = text_overlay(
        &settings_storage::StorageSettings::defaults_for_home(&home).to_text(),
        &module_overrides(cfg, "storage"),
    );
    let mut s = settings_storage::StorageSettings::parse(&text, &home);
    // Core Storage page owns the sense toggle + cleanup cadence,
    // judged raw: a junk schedule never coerces to "never"
    // (no cleanup) over the extension model.
    if let Some(v) = core_bool(cfg, "storage.sense") {
        s.sense.enabled = v;
    }
    match cfg.get_string("storage.cleanup_schedule") {
        Some("weekly") => {
            s.sense.empty_trash_after_days = Some(7);
            s.sense.delete_temp_after_days = Some(7);
        }
        Some("monthly") => {
            s.sense.empty_trash_after_days = Some(30);
            s.sense.delete_temp_after_days = Some(30);
        }
        Some("never") => {
            s.sense.empty_trash_after_days = None;
            s.sense.delete_temp_after_days = None;
        }
        _ => {}
    }
    s
}

/// Default-app assignments from the core Default Apps page
/// (browser/mail/files desktop ids + the MIME keys each role
/// owns). Terminal has no freedesktop default key and is not
/// claimed here.
fn build_default_apps(cfg: &Config) -> settings_apps::DefaultApps {
    let core = settings::Settings::from_config(cfg);
    let mut installed = settings_apps::InstalledApps::new();
    let mut defaults = settings_apps::DefaultApps::new();
    for (role, app_id) in [
        ("browser", &core.default_browser),
        ("mail", &core.default_mail),
        ("files", &core.default_files),
    ] {
        // Desktop-id identity, judged before cloning into the
        // model or any executor argv: bounded segments only,
        // never a path, assignment, or invisible-spoofed id.
        if app_id.is_empty()
            || app_id.len() > 256
            || !app_id
                .split('.')
                .all(|seg| valid_id_segment(seg) || seg == "desktop")
        {
            continue;
        }
        let mimes = settings::default_app_mimes(role);
        if installed.get(app_id).is_none() {
            let mut app = settings_apps::InstalledApp::new(app_id, app_id, app_id);
            app.mime_types = mimes.iter().map(|m| m.to_string()).collect();
            if installed.add(app).is_err() {
                continue;
            }
        }
        for mime in mimes {
            let _ = defaults.set_for_mime(&installed, mime, app_id);
        }
    }
    defaults
}

/// Startup entries from the live autostart snapshot.
fn build_startup_apps() -> settings_apps::StartupApps {
    let snap = settings::snapshot();
    let mut startup = settings_apps::StartupApps::new();
    for entry in snap.autostart.iter().take(1024) {
        // Bounded before cloning snapshot fields into the model;
        // one exact `.desktop` suffix, never repeated trimming.
        if entry.file.len() > 512 || entry.name.len() > 512 || entry.exec.len() > 4096 {
            continue;
        }
        let id = entry
            .file
            .strip_suffix(".desktop")
            .unwrap_or(&entry.file)
            .to_string();
        let _ = startup.add(settings_apps::StartupEntry {
            id,
            name: entry.name.clone(),
            command: if entry.exec.is_empty() {
                entry.file.clone()
            } else {
                entry.exec.clone()
            },
            enabled: entry.enabled,
            delay_secs: 0,
            impact: settings_apps::StartupImpact::Low,
            source: settings_apps::StartupSource::XdgAutostart,
        });
    }
    startup
}

// Round-2 non-applet host surfaces reconstruct in
// `settings_applet_backends::non_applet_host_outcome`
// (fail-closed on corrupt overrides); the applet host
// surfaces (advanced / explorer_options / speech) reconstruct
// from their backend state in `applet_host_outcome` there.

/// Run one host surface's executor against the persisted state.
/// `None` for non-host modules. This is the single entry point
/// the GUI write path, the apply buttons, and the batch engine
/// share, so the three can never drift.
pub fn host_apply_outcome(
    module: &str,
    cfg: &Config,
    runner: &dyn crate::settings_backends::CommandRunner,
    os: crate::settings_personalization::OsKind,
) -> Option<crate::settings_backends::HostOutcome> {
    Some(match module {
        "input" => settings_input::apply_input_with(runner, os, &build_input(cfg)),
        "accessibility" => {
            settings_accessibility::apply_accessibility_with(runner, os, &build_accessibility(cfg))
        }
        "time_language" => {
            settings_time_language::apply_time_language_with(runner, os, &build_time_language(cfg))
        }
        "multitasking" => {
            settings_multitasking::apply_multitasking_with(runner, os, &build_multitasking(cfg))
        }
        "privacy_security" => {
            settings_privacy_security::apply_privacy_with(runner, os, &build_privacy(cfg))
        }
        "search" => settings_search::apply_search_with(
            runner,
            os,
            &build_search(cfg),
            &settings::home_dir().to_string_lossy(),
        ),
        "storage" => settings_storage::apply_storage_with(runner, os, &build_storage(cfg)),
        "apps" => settings_apps::apply_default_apps_with(runner, os, &build_default_apps(cfg)),
        // Round-2 non-applet pages: reconstruction (with its
        // fail-closed corrupt-override refusal) lives in the
        // applet-backends dispatch; `None` there means the
        // module has no host executor at all.
        _ => return settings_applet_backends::non_applet_host_outcome(module, cfg, runner, os),
    })
}

/// Status suffix for a confirmed host-module write: the
/// executor's honest outcome, never a bare "stored".
fn host_write_suffix(module: &str) -> Option<String> {
    let cfg = settings::load_config_file();
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(20),
    };
    let outcome = host_apply_outcome(
        module,
        &cfg,
        &runner,
        crate::settings_personalization::OsKind::current(),
    )?;
    Some(format!(" (host: {})", outcome.message))
}

/// Host suffix for a row whose own backend leg already ran
/// (backend-write rows on host pages — gaming game mode, sound
/// mono/EQ/mic, power profiles): the confirmation promised the
/// whole page applies, so the page executor runs too and its
/// outcome rides after the row's own leg. Empty for non-host
/// modules and for apps, whose writes never apply defaults.
fn host_suffix_after_backend(row_id: &str) -> String {
    match applet_module_of(row_id) {
        Some(module) if module != "apps" && is_host_module(module) => {
            host_write_suffix(module).unwrap_or_default()
        }
        _ => String::new(),
    }
}

/// Execute a confirmed host button (apply / cleanup / uninstall).
fn apply_host_button(row: &Row) -> Option<Result<String, String>> {
    if !is_host_button_id(&row.id) {
        return None;
    }
    let cfg = settings::load_config_file();
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(60),
    };
    let os = crate::settings_personalization::OsKind::current();
    let message = match row.id.as_str() {
        "ext.storage.host.cleanup_now" => {
            // Destructive and confirmation-gated by the caller;
            // counts are measured, never estimated.
            let trash = settings::empty_trash();
            let thumbs = settings::clear_thumbnail_cache();
            match (trash, thumbs) {
                (Ok((t_items, t_bytes)), Ok((c_items, c_bytes))) => format!(
                    "Cleanup done: {} trash item(s) ({}) and {} thumbnail(s) ({}) deleted",
                    t_items,
                    settings::human_bytes(t_bytes),
                    c_items,
                    settings::human_bytes(c_bytes)
                ),
                (Err(e), _) => format!("Cleanup failed emptying trash: {e}"),
                (_, Err(e)) => format!("Cleanup failed clearing thumbnail cache: {e}"),
            }
        }
        "ext.apps.host.apply_defaults" => {
            settings_apps::apply_default_apps_with(&runner, os, &build_default_apps(&cfg)).message
        }
        "ext.apps.host.apply_startup" => {
            settings_apps::apply_startup_with(&runner, os, &build_startup_apps()).message
        }
        "ext.apps.uninstall.run" => {
            // The picker override names the target; the plan is
            // confirmed by the caller's confirmation dialog, and
            // the executor re-checks system-app protection.
            let target = cfg
                .get_string("ext.apps.uninstall.target")
                .unwrap_or_default()
                .to_string();
            if target.is_empty() {
                "Uninstall not run: pick an app in the uninstall list first".into()
            } else {
                let home = settings::home_dir();
                match settings_apps::discover_uninstallable_apps(
                    os,
                    &home,
                    &settings_apps::local_app_data_dir(&home),
                )
                .into_iter()
                .find(|a| a.id == target)
                {
                    Some(app) => {
                        let plan = settings_apps::UninstallPlan {
                            app_id: app.id.clone(),
                            app_name: app.name.clone(),
                            remove_data: false,
                            reclaim_bytes: 0,
                            kept_data_bytes: 0,
                            affected_defaults: Vec::new(),
                            startup_entry_ids: Vec::new(),
                            explicit_permissions: 0,
                            requires_admin: false,
                            warnings: Vec::new(),
                            state: settings_apps::PlanState::Confirmed,
                        };
                        settings_apps::execute_uninstall_with(&runner, os, &plan, &app).message
                    }
                    None => format!(
                        "Uninstall not run: {target:?} is not an installed app Crabby can uninstall on this host", target = crate::core::bounded_echo(&target)),
                }
            }
        }
        _ => {
            let module = applet_module_of(&row.id)?;
            host_apply_outcome(module, &cfg, &runner, os)?.message
        }
    };
    let _ = crate::settings_bundle::record_history(&row.id, &message);
    Some(Ok(format!("{}: {}", render_bounded(&row.label), message)))
}

/// The explicit apply button prepended to every host page, so a
/// surface is operable even where its rows are read-only info.
fn host_apply_row(module: &str, cfg: &Config) -> Row {
    use crate::settings_bundle::{chrome, Chrome, Lang};
    let lang = Lang::from_id(cfg.get_string("time.language").unwrap_or("en-us"));
    let (native, label, desc) = match module {
        "apps" => (
            "host.apply_defaults",
            chrome(Chrome::ApplyDefaultsToHost, lang).to_string(),
            "Writes the core Default Apps choices to the host (xdg-mime / duti; Windows UserChoice is hash-protected and refuses by name). Partial and refused legs are reported, never faked."
                .to_string(),
        ),
        "storage" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies cleanup policy and save locations to the host now. Legs with no honest stock command refuse by name; nothing is deleted by this button."
                .to_string(),
        ),
        "privacy_security" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies camera, microphone, location, activity and lock policy to the host now. Every leg is reported; refused legs stay stored only."
                .to_string(),
        ),
        "accounts" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies this page's sign-in-on-wake policy to the host now. Auto-login, PIN, sync and email legs have no unprivileged writer and refuse by name; no credentials are changed."
                .to_string(),
        ),
        "devices" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies Bluetooth, autoplay and default-printer preferences to the host now. Per-device actions keep their own buttons; legs with no stock command refuse by name."
                .to_string(),
        ),
        "display" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies fractional scaling, display sleep and lock-on-sleep to the host now. Monitor topology is not stored in overrides, so orientation/arrangement legs are absent; HDR/VRR legs refuse by name."
                .to_string(),
        ),
        "system_update" => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies update and clipboard-history preferences to the host now; it does not check for, download or install updates. Channel, restart-scheduling and remote legs refuse by name."
                .to_string(),
        ),
        _ => (
            "host.apply",
            chrome(Chrome::ApplyToHost, lang).to_string(),
            "Applies this page's stored preferences to the host now (allowlisted unprivileged tools, GNOME read-back verified). Partial and refused legs are reported by name."
                .to_string(),
        ),
    };
    row(
        module,
        native,
        label,
        desc,
        RowKind::Button {
            label: "Apply".into(),
            danger: false,
        },
    )
}

// ---------- confirmation-gated writes ----------

/// Map a devices button row to its backend effect, resolving
/// the target device from the live snapshot. `None` for rows
/// that are not executable device actions.
fn device_effect_for(row: &Row) -> Option<settings_devices::Effect> {
    let native = row.id.strip_prefix("ext.devices.")?;
    let snap = settings_devices::snapshot();
    let first_id = |devices: &[settings_devices::Device]| {
        devices
            .first()
            .map(|d| d.id.clone())
            .unwrap_or_else(|| "default".into())
    };
    match native {
        "bluetooth.scan" => {
            Some(settings_devices::Effect::RequestBluetoothScan { timeout_secs: 10 })
        }
        "printers.add" => Some(settings_devices::Effect::CupsAddPrinter),
        "scanners.scan" => Some(settings_devices::Effect::SaneScan {
            id: first_id(&snap.scanners),
        }),
        "cameras.preview" => Some(settings_devices::Effect::CameraPreview {
            id: first_id(&snap.cameras),
        }),
        "pens.calibrate" => Some(settings_devices::Effect::PenCalibrate {
            id: first_id(&snap.pens),
        }),
        "usb.eject" => {
            let target = snap
                .usb_devices
                .iter()
                .find(|d| d.kind == settings_devices::DeviceKind::Storage)
                .or_else(|| snap.usb_devices.first())
                .map(|d| d.id.clone())
                .unwrap_or_else(|| "default".into());
            Some(settings_devices::Effect::EjectUsb { id: target })
        }
        _ => None,
    }
}

/// Execute a confirmed devices button through the backend
/// executor and report its honest outcome. Scan output lands
/// in ~/Pictures with a timestamped name (created on demand
/// only when a SANE device actually scans).
fn apply_device_button(row: &Row) -> Option<Result<String, String>> {
    let effect = device_effect_for(row)?;
    let timeout = match &effect {
        settings_devices::Effect::RequestBluetoothScan { timeout_secs } => {
            std::time::Duration::from_secs(u64::from(*timeout_secs) + 5)
        }
        settings_devices::Effect::SaneScan { .. } => std::time::Duration::from_secs(60),
        _ => std::time::Duration::from_secs(15),
    };
    let runner = crate::settings_backends::SystemRunner { timeout };
    let pictures = std::env::var_os("HOME")
        .map(|h| std::path::PathBuf::from(h).join("Pictures"))
        .unwrap_or_else(|| std::path::PathBuf::from("Pictures"));
    let scan_output = pictures.join(format!(
        "crabby-scan-{}.png",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    ));
    if matches!(effect, settings_devices::Effect::SaneScan { .. }) {
        let _ = std::fs::create_dir_all(&pictures);
    }
    let outcome = settings_devices::execute_effect(
        &effect,
        &runner,
        std::path::Path::new("/sys"),
        Some(&scan_output),
    );
    let _ = crate::settings_bundle::record_history(&row.id, &outcome.message);
    Some(Ok(format!(
        "{}: {}",
        render_bounded(&row.label),
        outcome.message
    )))
}

/// Button rows that execute a real backend on confirm instead of
/// storing "requested": power session actions, update check /
/// Crabby-settings reset, sound test/reset, account sign-in
/// configuration. Restart/shutdown refuse here (typed phrase
/// required, which a click-confirm cannot supply); system reset
/// refuses (no reinstall backend). Everything else returns None
/// and keeps the stored-preference path.
fn backend_button(row: &Row) -> Option<Result<String, String>> {
    let runner = |secs: u64| crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(secs),
    };
    let outcome: Option<String> = match row.id.as_str() {
        "ext.network.network.wifi.scan" => Some(
            match settings_network::scan_wifi_networks_with(&runner(15)) {
                Ok(nets) if nets.is_empty() => "no networks found".to_string(),
                Ok(nets) => {
                    let shown: Vec<String> = nets
                        .iter()
                        .take(8)
                        .map(|n| {
                            format!(
                                "{}{} ({}%, {})",
                                render_bounded(&n.ssid),
                                if n.connected { " [connected]" } else { "" },
                                n.signal_percent()
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "?".into()),
                                n.security.as_str()
                            )
                        })
                        .collect();
                    format!("{} network(s): {}", nets.len(), shown.join(", "))
                }
                Err(outcome) => outcome.message,
            },
        ),
        "ext.network.network.vpn.connect" => Some({
            use crate::settings_network_backend as nb;
            let tools = nb::NetTools::probe_path();
            match nb::list_connections(&runner(15), tools) {
                Ok(conns) => {
                    let vpns: Vec<&nb::NmConnection> =
                        conns.iter().filter(|c| c.is_vpn()).collect();
                    if vpns.is_empty() {
                        "no VPN profiles in NetworkManager".to_string()
                    } else {
                        let shown: Vec<String> = vpns
                            .iter()
                            .take(8)
                            .map(|c| {
                                format!(
                                    "{}{}",
                                    render_bounded(&c.name),
                                    if c.is_active() { " [active]" } else { "" }
                                )
                            })
                            .collect();
                        format!("VPN profiles: {}", shown.join(", "))
                    }
                }
                Err(e) => format!("VPN check unavailable: {e}"),
            }
        }),
        "ext.power.power.session.sleep" => Some(
            settings_power::execute_session_action_with(
                settings_power::SessionAction::Sleep,
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.power.power.session.hibernate" => Some(
            settings_power::execute_session_action_with(
                settings_power::SessionAction::Hibernate,
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.power.power.session.lock" => Some(
            settings_power::execute_session_action_with(
                settings_power::SessionAction::Lock,
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.power.power.session.logout" => Some(
            settings_power::execute_session_action_with(
                settings_power::SessionAction::LogOut,
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.power.power.session.restart" | "ext.power.power.session.shutdown" => Some(
            settings_power::execute_session_action_with(
                if row.id.ends_with("restart") {
                    settings_power::SessionAction::Restart
                } else {
                    settings_power::SessionAction::Shutdown
                },
                None,
                true,
                &runner(15),
            )
            .message,
        ),
        "ext.system_update.update.check" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let os_release = crate::read_text_capped(
                std::path::Path::new("/etc/os-release"),
                64 * 1024,
            )
            .unwrap_or_default();
            let mut cfg = settings_system_update::UpdateConfig::default();
            Some(
                cfg.check_for_updates_with(now, &runner(60), &os_release)
                    .summary(),
            )
        }
        "ext.system_update.recovery.reset_settings" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let dir = settings::home_dir().join(".config/crabby");
            Some(
                settings_system_update::reset_crabby_settings(&dir, now)
                    .unwrap_or_else(|e| e),
            )
        }
        "ext.system_update.recovery.reset_system" => Some(
            "System reset not run: no reinstall backend exists; this stays a gated plan (backup, power, typed RESET) in Recovery".into(),
        ),
        "ext.sound.sound.test" => Some(
            settings_sound::play_test_sound_with(
                &runner(15),
                &settings_sound::default_sound_roots(),
            )
            .message,
        ),
        "ext.sound.sound.reset" => {
            Some(settings_sound::reset_sound_with(&runner(15)).message)
        }
        "ext.accounts.accounts.signin.password"
        | "ext.accounts.accounts.signin.pin"
        | "ext.accounts.accounts.signin.fingerprint"
        | "ext.accounts.accounts.signin.face" => {
            let method = match row.id.rsplit('.').next() {
                Some("password") => settings_accounts::SignInMethod::Password,
                Some("pin") => settings_accounts::SignInMethod::Pin,
                Some("fingerprint") => settings_accounts::SignInMethod::Fingerprint,
                _ => settings_accounts::SignInMethod::Face,
            };
            let username = std::env::var("USER").unwrap_or_default();
            // Executor argv is judged here too: only an identity
            // token reaches the sign-in executor, never a padded,
            // option-shaped, or credential-shaped USER value.
            if username.is_empty()
                || username.len() > 64
                || !username
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                || username.starts_with(['-', '.'])
            {
                Some(
                    "Sign-in not run: the current username is not a plain account identity"
                        .into(),
                )
            } else {
                Some(
                    settings_accounts::configure_signin_with(
                    method,
                    &runner(120),
                    &crate::settings_backends::path_dirs(),
                        &username,
                    )
                    .message,
                )
            }
        }
        "ext.accounts.accounts.family.add" => Some(
            "Add account not run: creating a system account needs admin (useradd); Crabby never escalates from Settings".into(),
        ),
        _ => None,
    };
    let message = outcome?;
    let _ = crate::settings_bundle::record_history(&row.id, &message);
    Some(Ok(format!("{}: {}", render_bounded(&row.label), message)))
}

fn is_backend_button(id: &str) -> bool {
    matches!(
        id,
        "ext.network.network.wifi.scan"
            | "ext.network.network.vpn.connect"
            | "ext.power.power.session.sleep"
            | "ext.power.power.session.hibernate"
            | "ext.power.power.session.lock"
            | "ext.power.power.session.logout"
            | "ext.power.power.session.restart"
            | "ext.power.power.session.shutdown"
            | "ext.system_update.update.check"
            | "ext.system_update.recovery.reset_settings"
            | "ext.system_update.recovery.reset_system"
            | "ext.sound.sound.test"
            | "ext.sound.sound.reset"
            | "ext.accounts.accounts.signin.password"
            | "ext.accounts.accounts.signin.pin"
            | "ext.accounts.accounts.signin.fingerprint"
            | "ext.accounts.accounts.signin.face"
            | "ext.accounts.accounts.family.add"
    )
}

/// Stored writes that also apply through a real backend after
/// the override persists. Returns the honest suffix; a backend
/// failure never undoes the stored preference and says so.
fn backend_write_suffix(row: &Row, value: &str) -> Option<String> {
    // Judged before any lowercase clone or executor argv: a
    // backend-write value is a short validated token.
    if value.len() > 128
        || value
            .chars()
            .any(|c| c.is_control() || crate::settings_deeplink::is_invisible_char(c))
    {
        return None;
    }
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(15),
    };
    let on = value == "on";
    let message = match row.id.as_str() {
        "ext.network.network.wifi_enabled" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetWifiEnabled(on),
                &runner,
            )
            .message
        }
        "ext.network.network.airplane_mode" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetAirplaneMode(on),
                &runner,
            )
            .message
        }
        "ext.network.network.ethernet_enabled" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetEthernetEnabled(on),
                &runner,
            )
            .message
        }
        "ext.network.network.wifi.auto_connect" => {
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetWifiAutoConnect(on),
                &runner,
            )
            .message
        }
        "ext.network.network.wifi.mac_randomization" => {
            let mode = settings_network::MacRandomization::from_str(value)?;
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetMacRandomization(mode),
                &runner,
            )
            .message
        }
        "ext.network.network.proxy.mode" => {
            let mut proxy = settings_network::ProxySettings::default();
            proxy.mode = match value.to_ascii_lowercase().as_str() {
                "off" | "none" => settings_network::ProxyMode::Off,
                "manual" => settings_network::ProxyMode::Manual,
                "auto-pac" | "auto" | "pac" => settings_network::ProxyMode::AutoPac,
                _ => return None,
            };
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetProxy(proxy),
                &runner,
            )
            .message
        }
        "ext.network.network.dns.mode" => {
            let mut dns = settings_network::DnsSettings::default();
            dns.mode = match value.to_ascii_lowercase().as_str() {
                "auto" => settings_network::DnsMode::Auto,
                "manual" => settings_network::DnsMode::Manual,
                "doh" => settings_network::DnsMode::EncryptedHttps,
                "dot" => settings_network::DnsMode::EncryptedTls,
                _ => return None,
            };
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetDns(dns),
                &runner,
            )
            .message
        }
        "ext.network.network.firewall.enabled" | "ext.network.network.firewall.profile" => {
            // The confirmed value is what the executor judges,
            // never a default: toggling the firewall off must
            // not apply an enabled default, and a profile write
            // carries the chosen profile plus the stored toggle.
            let cfg = settings::load_config_file();
            let mut fw = settings_network::FirewallSettings::default();
            fw.enabled = cfg
                .get_string("ext.network.network.firewall.enabled")
                .map(|v| v == "on")
                .unwrap_or(true);
            if let Some(profile) = cfg
                .get_string("ext.network.network.firewall.profile")
                .and_then(settings_network::FirewallProfile::from_str)
            {
                fw.profile = profile;
            }
            if row.id.ends_with("firewall.enabled") {
                fw.enabled = on;
            } else {
                fw.profile = settings_network::FirewallProfile::from_str(value)?;
            }
            settings_network::apply_agent_action_with(
                &settings_network::AgentAction::SetFirewall(fw),
                &runner,
            )
            .message
        }
        "ext.network.network.ip.v4_mode" | "ext.network.network.ip.v6_mode" => {
            use crate::settings_network_backend as nb;
            let tools = nb::NetTools::probe_path();
            let mode = settings_network::IpMode::from_str(value)?;
            let snap = settings_network::snapshot();
            let conns = nb::list_connections(&runner, tools).unwrap_or_default();
            let default_iface = snap.default_gateway_v4.as_ref().map(|(i, _)| i.clone());
            match nb::pick_target_connection(&conns, default_iface.as_deref()) {
                Some(target) => {
                    match nb::plan_ip_mode(tools, &target.name, row.id.contains("v6"), mode) {
                        Ok(plan) => nb::execute_net_plan(&runner, &plan, true)
                            .suffix()
                            .trim()
                            .trim_start_matches('(')
                            .trim_end_matches(')')
                            .to_string(),
                        Err(reason) => format!("stored; {reason}"),
                    }
                }
                None => "stored; no active connection to apply IP assignment to".into(),
            }
        }
        "ext.network.network.metered_default" => {
            use crate::settings_network_backend as nb;
            let tools = nb::NetTools::probe_path();
            let snap = settings_network::snapshot();
            let conns = nb::list_connections(&runner, tools).unwrap_or_default();
            let default_iface = snap.default_gateway_v4.as_ref().map(|(i, _)| i.clone());
            match nb::pick_target_connection(&conns, default_iface.as_deref()) {
                Some(target) => match nb::plan_metered(tools, &target.name, on) {
                    Ok(plan) => nb::execute_net_plan(&runner, &plan, true)
                        .suffix()
                        .trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')')
                        .to_string(),
                    Err(reason) => format!("stored; {reason}"),
                },
                None => "stored; no active connection to mark metered".into(),
            }
        }
        "ext.network.network.hotspot.enabled" => {
            use crate::settings_network_backend as nb;
            if on {
                "stored; secured hotspot needs a transient password, never stored".into()
            } else {
                let tools = nb::NetTools::probe_path();
                match nb::plan_hotspot(
                    tools,
                    &settings_network::HotspotSettings::default(),
                    None,
                    None,
                ) {
                    Ok(plan) => nb::execute_net_plan(&runner, &plan, true)
                        .suffix()
                        .trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')')
                        .to_string(),
                    Err(reason) => format!("stored; {reason}"),
                }
            }
        }
        "ext.gaming.gaming.game_mode.enabled" => {
            let mut cfg = settings_gaming::GameModeSettings::default();
            cfg.enabled = on;
            settings_gaming::apply_game_mode_with(&cfg, &runner).message
        }
        "ext.sound.sound.mono_audio" => settings_sound::set_mono_audio_with(&runner, on).message,
        "ext.sound.sound.spatial" => {
            let mode = settings_sound::SpatialMode::ALL
                .iter()
                .copied()
                .find(|m| m.label().eq_ignore_ascii_case(value))
                .or_else(|| settings_sound::SpatialMode::from_name(value))?;
            settings_sound::set_spatial_with(&runner, mode, &settings_sound::default_hrir_roots())
                .message
        }
        "ext.sound.sound.virtual_surround" => {
            settings_sound::set_virtual_surround_with(
                &runner,
                on,
                &settings_sound::default_hrir_roots(),
            )
            .message
        }
        "ext.sound.sound.equalizer" => {
            let preset = match value.to_ascii_lowercase().as_str() {
                "off" => None,
                "flat" => Some("flat"),
                "bass boost" => Some("bass-boost"),
                "treble boost" => Some("treble-boost"),
                "vocal" => Some("vocal"),
                "loudness" => Some("loudness"),
                _ => return None,
            };
            let eq = preset
                .and_then(settings_sound::Equalizer::preset)
                .unwrap_or_default();
            settings_sound::set_equalizer_with(&runner, &eq, "Equalizer").message
        }
        "ext.sound.sound.bass_boost" => {
            let eq = if on {
                settings_sound::Equalizer::preset("bass-boost").unwrap_or_default()
            } else {
                settings_sound::Equalizer::flat()
            };
            settings_sound::set_equalizer_with(&runner, &eq, "Bass boost").message
        }
        "ext.sound.sound.loudness_equalization" => {
            let eq = if on {
                settings_sound::Equalizer::preset("loudness").unwrap_or_default()
            } else {
                settings_sound::Equalizer::flat()
            };
            settings_sound::set_equalizer_with(&runner, &eq, "Loudness equalization").message
        }
        "ext.sound.sound.noise_suppression"
        | "ext.sound.sound.echo_cancellation"
        | "ext.sound.sound.auto_gain_control" => {
            // One echo-cancel module serves all three toggles; the
            // stored overrides for the other two are honoured.
            let cfg = settings::load_config_file();
            let stored = |id: &str| {
                cfg.get_string(&format!("ext.sound.{id}"))
                    .map(|v| v == "on")
                    .unwrap_or(false)
            };
            let mut e = settings_sound::Enhancements::default();
            e.noise_suppression = stored("sound.noise_suppression");
            e.echo_cancellation = stored("sound.echo_cancellation");
            e.auto_gain_control = stored("sound.auto_gain_control");
            match row.id.as_str() {
                "ext.sound.sound.noise_suppression" => e.noise_suppression = on,
                "ext.sound.sound.echo_cancellation" => e.echo_cancellation = on,
                _ => e.auto_gain_control = on,
            }
            settings_sound::set_mic_enhancements_with(&runner, &e).message
        }
        "ext.power.power.profile.ac" | "ext.power.power.profile.battery" => {
            let profile = match value.to_ascii_lowercase().as_str() {
                "saver" | "power saver" | "power-saver" => settings_power::PowerProfile::Saver,
                "balanced" => settings_power::PowerProfile::Balanced,
                "performance" => settings_power::PowerProfile::Performance,
                _ => return None,
            };
            settings_power::apply_profile_with(profile, &runner).message
        }
        _ => return None,
    };
    Some(format!(" (backend: {message})"))
}

fn is_backend_write(id: &str) -> bool {
    matches!(
        id,
        "ext.network.network.wifi_enabled"
            | "ext.network.network.airplane_mode"
            | "ext.network.network.ethernet_enabled"
            | "ext.network.network.wifi.auto_connect"
            | "ext.network.network.wifi.mac_randomization"
            | "ext.network.network.proxy.mode"
            | "ext.network.network.dns.mode"
            | "ext.network.network.firewall.enabled"
            | "ext.network.network.firewall.profile"
            | "ext.network.network.ip.v4_mode"
            | "ext.network.network.ip.v6_mode"
            | "ext.network.network.metered_default"
            | "ext.network.network.hotspot.enabled"
            | "ext.gaming.gaming.game_mode.enabled"
            | "ext.sound.sound.mono_audio"
            | "ext.sound.sound.spatial"
            | "ext.sound.sound.virtual_surround"
            | "ext.sound.sound.equalizer"
            | "ext.sound.sound.bass_boost"
            | "ext.sound.sound.loudness_equalization"
            | "ext.sound.sound.noise_suppression"
            | "ext.sound.sound.echo_cancellation"
            | "ext.sound.sound.auto_gain_control"
            | "ext.power.power.profile.ac"
            | "ext.power.power.profile.battery"
    )
}

/// Every extension write confirms first: these are stored
/// preferences, and the dialog says exactly that.
pub fn confirmation_for(row: &Row, action: Action) -> Confirmation {
    let what = match action {
        Action::Toggle => "toggle",
        Action::Choice(_) => "change",
        Action::Step(_) => "adjust",
        Action::Press => "request",
    };
    let (body, confirm_label) = match core_dispatch_target(&row.id) {
        Some(core_id) => (
            format!(
                "This changes the shared {core_id} setting and applies it through the core backend, exactly like the core Settings row."
            ),
            "Apply",
        ),
        None if is_host_button_id(&row.id) => (
            if row.id == "ext.storage.host.cleanup_now" {
                "This permanently deletes the trash contents and thumbnail cache now. This cannot be undone.".to_string()
            } else if row.id == "ext.apps.uninstall.run" {
                "This uninstalls the picked app through its package manager (flatpak --user / winget). System apps are protected and app data is kept. If no app is picked, nothing runs.".to_string()
            } else {
"This applies this page to the host now (allowlisted unprivileged tools, GNOME read-back verified). Legs with no honest stock command refuse by name in the result; nothing is reported applied unless it ran.".to_string()
            },
            if matches!(&row.kind, RowKind::Button { danger: true, .. }) {
                "Confirm"
            } else {
                "Apply"
            },
        ),
        None if applet_module_of(&row.id).map(is_host_module).unwrap_or(false) => (
            format!(
                "This stores the preference locally ({}) and applies the whole page to the host now (allowlisted unprivileged tools, GNOME read-back verified). Partial and refused legs are reported by name; a backend failure does not undo the stored preference.",
                render_bounded(&row.id)
            ),
            "Apply",
        ),
        None if is_backend_button(&row.id) => (
            format!(
                "This runs the real backend for {} now (allowlisted unprivileged tools with read-back where the tool reports state; restart/shutdown still need their typed phrase, privileged actions refuse). Nothing is stored as a preference.",
                render_bounded(&row.label)
            ),
            "Run",
        ),
        None if is_backend_write(&row.id) => (
            format!(
                "This stores the preference locally ({}) and applies it through the real backend now (allowlisted unprivileged tools, read-back where available). A backend failure is reported and does not undo the stored preference.",
                render_bounded(&row.id)
            ),
            "Apply",
        ),
        None if device_effect_for(row).is_some() => (
            format!(
                "This runs the device backend for {} now (allowlisted unprivileged tool: bluetoothctl / CUPS / SANE / v4l2-ctl / libinput / udisksctl) and reports what it actually did. Nothing is stored as a preference.",
                render_bounded(&row.label)
            ),
            "Run",
        ),
        None if applet_module_of(&row.id)
            .map(settings_applet_backends::has_backend)
            .unwrap_or(false) =>
        {
            (
                format!(
                    "This stores the preference locally ({}) and applies it to the applet backend state file{}.",
                    render_bounded(&row.id),
                    match applet_module_of(&row.id) {
                        Some("advanced") =>
                            ", syncing user-scope variables to environment.d for the next login",
                        Some("fonts") =>
                            ", syncing hidden families to a fontconfig reject conf",
                        Some("scheduler") =>
                            ", writing systemd user timer/service units (not enabled or run)",
                        _ => "",
                    }
                ),
                "Apply",
            )
        }
        None => (
            format!(
                "This stores the preference locally ({}). No system backend applies it yet, and nothing else changes.",
                render_bounded(&row.id)
            ),
            "Store",
        ),
    };
    Confirmation {
        title: format!("{} {}?", capitalize(what), render_bounded(&row.label)),
        body,
        confirm_label: confirm_label.into(),
        danger: matches!(&row.kind, RowKind::Button { danger: true, .. }),
    }
}

/// Module slug of an extension row id (`ext.<module>.<native>`).
fn applet_module_of(id: &str) -> Option<&str> {
    if !valid_ext_id(id) {
        return None;
    }
    id.strip_prefix("ext.")?.split_once('.').map(|(m, _)| m)
}

fn capitalize(s: &str) -> String {
    // Bounded before cloning the tail.
    let s = if s.len() > 64 {
        s.get(..64).unwrap_or("")
    } else {
        s
    };
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// Persist a confirmed extension write as an override, merge-saved
/// so core/explorer keys in the shared file survive.
pub fn apply_write(
    row: &Row,
    action: Action,
    choice_value: Option<&str>,
) -> Result<String, String> {
    // Identity first: a forged, folded, Cf-bearing, or
    // unregistered-module row id writes nothing, anywhere.
    if !valid_ext_id(&row.id) {
        return Err(format!(
            "{:?} is not a registered extension row",
            render_bounded(&row.id)
        ));
    }
    if let Some(core_id) = core_dispatch_target(&row.id) {
        return apply_dispatched_write(row, core_id, action, choice_value);
    }
    if action == Action::Press {
        if let Some(result) = apply_host_button(row) {
            return result;
        }
        if let Some(result) = apply_device_button(row) {
            return result;
        }
        if let Some(result) = backend_button(row) {
            return result;
        }
    }
    let value = match (&row.kind, action) {
        (RowKind::Toggle { on, locked }, Action::Toggle) => {
            if *locked {
                return Err(format!("{} is locked", render_bounded(&row.label)));
            }
            if *on {
                "off".into()
            } else {
                "on".into()
            }
        }
        (RowKind::Choice { options, .. }, Action::Choice(j)) => {
            // A caller-supplied value must be one of the row's own
            // options; arbitrary strings never persist. Judged
            // on length/class before scanning or cloning, and a
            // control/invisible-bearing option never persists.
            let chosen: &str = if let Some(v) = choice_value {
                if v.len() > 8192 || !options.iter().take(4096).any(|o| o.len() <= 8192 && o == v) {
                    return Err(format!(
                        "invalid choice {:?} for {}",
                        render_bounded(v),
                        render_bounded(&row.label)
                    ));
                }
                v
            } else {
                options
                    .get(j)
                    .map(String::as_str)
                    .ok_or_else(|| "invalid choice".to_string())?
            };
            if chosen.len() > 8192
                || chosen
                    .chars()
                    .any(|c| c.is_control() || crate::settings_deeplink::is_invisible_char(c))
            {
                return Err(format!("invalid choice for {}", render_bounded(&row.label)));
            }
            chosen.to_string()
        }
        (RowKind::Stepper { label, .. }, Action::Step(d)) => {
            // Spec-driven step/range/unit: ms/px/min/days rows
            // write real values instead of refusing, and percent
            // rows outside 0..=100 clamp to their native range.
            stepper_write_value(&row.id, label, d)
                .ok_or_else(|| format!("{} is not a stepper", render_bounded(&row.label)))?
        }
        (RowKind::Button { .. }, Action::Press) => {
            // Host/header buttons are actions handled above or
            // not writable at all; a forged one never stores a
            // "requested" override under a host key.
            let native = row
                .id
                .strip_prefix("ext.")
                .and_then(|r| r.split_once('.'))
                .map(|(_, n)| n)
                .unwrap_or("");
            if native.starts_with("host.") || native == "__header" {
                return Err(format!(
                    "{} is not a writable button",
                    render_bounded(&row.label)
                ));
            }
            "requested".into()
        }
        _ => return Err(format!("{} is read-only", render_bounded(&row.label))),
    };
    let shown_value = render_bounded(&value);
    let old_value = settings::load_config_file()
        .get_string(&override_key(&row.id))
        .filter(|v| v.len() <= 8192)
        .map(str::to_string);
    let mut owned = Config::new();
    owned.set(&override_key(&row.id), ConfigValue::String(value.clone()));
    settings::write_config_merged(&owned).map_err(|e| e.to_string())?;
    let _ = crate::settings_bundle::record_history(&row.id, &value);
    record_journal(
        &row.id,
        old_value.as_deref(),
        Some(&value),
        crate::settings_change_history::ChangeSource::User,
    );
    // Applet modules with a file backend: sync the module's
    // full override set into its backend state (and external
    // consumers where they exist). A sync failure never undoes
    // the stored override; it is reported honestly instead.
    if let Some(module) = applet_module_of(&row.id) {
        if settings_applet_backends::has_backend(module) {
            let cfg = settings::load_config_file();
            // Merged judgement, not raw flatten: a folded or
            // wrong-typed restrictive override syncs its
            // restrictive value to the backend instead of the
            // canonical permissive one.
            let overrides = collect_module_overrides(&cfg, module, None);
            let roots = settings_applet_backends::default_roots();
            return Ok(
                match settings_applet_backends::sync_module(&roots, module, &overrides) {
                    Ok(report) => {
                        let mut msg = format!(
                            "{} stored as {shown_value}; {}",
                            render_bounded(&row.label),
                            report.suffix()
                        );
                        // Round-2 host executor (env / explorer
                        // options / speech): the confirmed write
                        // also applies the synced state to the
                        // host, outcome reported by name.
                        let runner = crate::settings_backends::SystemRunner {
                            timeout: std::time::Duration::from_secs(20),
                        };
                        if let Some(out) = settings_applet_backends::applet_host_outcome(
                            &roots,
                            module,
                            &runner,
                            crate::settings_personalization::OsKind::current(),
                        ) {
                            msg.push_str(&format!("; host: {}", out.message));
                        }
                        msg
                    }
                    Err(e) => format!(
                        "{} stored as {shown_value} (backend sync failed: {e})",
                        render_bounded(&row.label)
                    ),
                },
            );
        }
    }
    if row.id == "ext.devices.bluetooth.discoverable" {
        // Real backend: bluetoothctl discoverable on/off.
        let on = value == "on";
        let runner = crate::settings_backends::SystemRunner {
            timeout: std::time::Duration::from_secs(10),
        };
        use crate::settings_backends::CommandRunner as _;
        let argv: Vec<String> = vec![
            "bluetoothctl".into(),
            "discoverable".into(),
            if on { "on".into() } else { "off".into() },
        ];
        let suffix = match runner.run(&argv) {
            Ok(out) if out.success && !out.stdout.contains("Failed") => {
                " (applied via bluetoothctl)".to_string()
            }
            Ok(out) => format!(
                " (stored; bluetoothctl did not confirm: {})",
                out.stdout.trim().lines().last().unwrap_or("no output")
            ),
            Err(e) => format!(" (stored; bluetoothctl unavailable: {e})"),
        };
        let host = host_suffix_after_backend(&row.id);
        return Ok(format!(
            "{} stored as {shown_value}{suffix}{host}",
            render_bounded(&row.label)
        ));
    }
    if let Some(suffix) = backend_write_suffix(row, &value) {
        let host = host_suffix_after_backend(&row.id);
        return Ok(format!(
            "{} stored as {shown_value}{suffix}{host}",
            render_bounded(&row.label)
        ));
    }
    if let Some(module) = applet_module_of(&row.id) {
        if is_host_module(module) {
            // Apps writes (picker, agent toggle) do not themselves
            // change host defaults/startup; the Apply buttons do.
            if module == "apps" {
                return Ok(format!(
                    "{} stored as {shown_value} (host defaults/startup change via the Apply buttons above)",
                    render_bounded(&row.label)
                ));
            }
            if let Some(suffix) = host_write_suffix(module) {
                return Ok(format!(
                    "{} stored as {shown_value}{suffix}",
                    render_bounded(&row.label)
                ));
            }
        }
    }
    Ok(format!(
        "{} stored as {shown_value} (no backend applies it yet)",
        render_bounded(&row.label)
    ))
}

/// Re-run a host page's executor after its overrides were
/// cleared, against the post-clear document. `Ok(note)` when
/// at least one leg applied (partial outcomes keep their
/// refused legs in the note); `Err` when no leg applied, so
/// callers report cleared-but-not-applied instead of claiming
/// the host reverted. `None` for modules with no page
/// executor to re-run (non-host pages, and apps).
fn cleared_host_resync(
    module: &str,
    cfg: &Config,
    runner: &dyn crate::settings_backends::CommandRunner,
    os: crate::settings_personalization::OsKind,
) -> Option<Result<String, String>> {
    if module == "apps" || !is_host_module(module) {
        return None;
    }
    let out = host_apply_outcome(module, cfg, runner, os)?;
    Some(if out.any_applied() {
        Ok(format!("{module}: host: {}", out.message))
    } else {
        Err(format!(
            "{module}: host resync after clear did not apply: {}",
            out.message
        ))
    })
}

/// Clear one extension override, returning the row to its model
/// default. False when no override existed.
///
/// For applet-backend modules the backend state is resynced in
/// the same step (key reverted to its default line, external
/// consumers re-synced, round-2 host executor re-run where one
/// exists): without it the backend file and consumer files
/// keep serving the cleared value and the row overlay shows
/// it as current. For host-executor pages the page executor
/// re-runs against the post-clear document, so the host stops
/// serving the cleared value too (apps excepted: its picker /
/// agent-toggle overrides never applied host defaults). A
/// resync failure — including a host outcome where no leg
/// applied — is an error naming that the override itself was
/// cleared, never a silent success.
pub fn clear_override(row_id: &str) -> Result<bool, String> {
    if !valid_ext_id(row_id) {
        return Err(format!(
            "{:?} is not a registered extension row",
            render_bounded(row_id)
        ));
    }
    let mut cfg = settings::load_config_file_checked()?;
    let old_value = cfg
        .get_string(&override_key(row_id))
        .filter(|v| v.len() <= 8192)
        .map(str::to_string);
    if !cfg.remove(&override_key(row_id)) {
        return Ok(false);
    }
    settings::write_config_document(&cfg).map_err(|e| e.to_string())?;
    let _ = crate::settings_bundle::record_history(row_id, "<reset to default>");
    record_journal(
        row_id,
        old_value.as_deref(),
        None,
        crate::settings_change_history::ChangeSource::Reset,
    );
    if let Some(module) = applet_module_of(row_id) {
        if settings_applet_backends::has_backend(module) {
            let native = row_id
                .strip_prefix(&format!("ext.{module}."))
                .unwrap_or(row_id)
                .to_string();
            let roots = settings_applet_backends::default_roots();
            settings_applet_backends::clear_module_keys(&roots, module, &[native]).map_err(
                |e| {
                    format!(
                        "{:?} override cleared, but applet backend resync failed: {e}",
                        render_bounded(row_id)
                    )
                },
            )?;
            let runner = crate::settings_backends::SystemRunner {
                timeout: std::time::Duration::from_secs(20),
            };
            let _ = settings_applet_backends::applet_host_outcome(
                &roots,
                module,
                &runner,
                crate::settings_personalization::OsKind::current(),
            );
        } else {
            let runner = crate::settings_backends::SystemRunner {
                timeout: std::time::Duration::from_secs(20),
            };
            if let Some(resync) = cleared_host_resync(
                module,
                &cfg,
                &runner,
                crate::settings_personalization::OsKind::current(),
            ) {
                resync.map_err(|e| {
                    format!("{:?} override cleared, but {e}", render_bounded(row_id))
                })?;
            }
        }
    }
    Ok(true)
}

// ---------- change journal wiring (undo/redo) ----------
//
// `settings_change_history` was a tested model with no writer:
// confirmed extension writes recorded only the append-only
// bundle history, so nothing could be undone. Every confirmed
// stored-override write and clear now also journals its
// old -> new transition (sensitive values dropped by the
// journal itself), and undo/redo restore the stored override.
// Host-module pages re-apply through their executor after a
// restore and applet-backend pages resync their backend state
// (plus host executor where one exists); backend-write rows
// (network radios, sound
// enhancements, ...) restore the stored preference only and
// say so — the next confirmed write re-runs their backend.

fn journal_file() -> std::path::PathBuf {
    let mut p = settings::Settings::file_path();
    p.set_file_name("settings-journal.txt");
    p
}

/// Best-effort journal append: history must never block or
/// undo a settings write that already persisted.
fn record_journal(
    key: &str,
    old: Option<&str>,
    new: Option<&str>,
    source: crate::settings_change_history::ChangeSource,
) {
    if !valid_ext_id(key)
        || old.is_some_and(|v| v.len() > 8192)
        || new.is_some_and(|v| v.len() > 8192)
    {
        return;
    }
    let path = journal_file();
    let mut journal = crate::settings_change_history::SettingsJournal::load_from(&path);
    let at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if journal.record(key, old, new, source, at_unix).is_ok() {
        let _ = journal.save_to(&path);
    }
}

/// Pure restore step: set or remove one extension override in
/// `cfg`. Refuses non-extension keys, so a planted journal
/// cannot rewrite core settings through undo.
fn apply_journal_restore(cfg: &mut Config, key: &str, value: Option<&str>) -> Result<(), String> {
    if !valid_ext_id(key)
        || value.is_some_and(|v| {
            v.len() > 8192
                || v.chars()
                    .any(|c| c.is_control() || crate::settings_deeplink::is_invisible_char(c))
        })
    {
        return Err(format!(
            "{:?} is not a registered extension row; not restored",
            render_bounded(key)
        ));
    }
    match value {
        Some(v) => cfg.set(&override_key(key), ConfigValue::String(v.to_string())),
        None => {
            cfg.remove(&override_key(key));
        }
    }
    Ok(())
}

fn journal_step(undo: bool) -> Result<String, String> {
    let path = journal_file();
    let mut journal = crate::settings_change_history::SettingsJournal::load_from(&path);
    let step = if undo { journal.undo() } else { journal.redo() };
    let Some((key, value)) = step else {
        return Err(if undo {
            "nothing to undo".into()
        } else {
            "nothing to redo".into()
        });
    };
    // Persist the cursor move first: if the config write then
    // fails, the opposite step can re-apply, and a planted
    // entry is not retried forever.
    journal
        .save_to(&path)
        .map_err(|e| format!("journal save failed: {e}"))?;
    let mut cfg = settings::load_config_file_checked()?;
    apply_journal_restore(&mut cfg, &key, value.as_deref())?;
    settings::write_config_document(&cfg).map_err(|e| e.to_string())?;
    let _ = crate::settings_bundle::record_history(
        &key,
        value.as_deref().unwrap_or("<reset to default>"),
    );
    let verb = if undo { "Undid" } else { "Redid" };
    let mut message = format!(
        "{verb} {}: stored override {}",
        render_bounded(&key),
        match &value {
            Some(v) => format!("restored to {}", render_bounded(v)),
            None => "cleared to the model default".to_string(),
        }
    );
    if let Some(module) = applet_module_of(&key) {
        if settings_applet_backends::has_backend(module) {
            // Applet-backend pages (incl. the advanced /
            // explorer_options / speech host surfaces): the
            // backend state file must follow the restored
            // override, and its host executor re-runs, exactly
            // as on a confirmed write/clear. A resync failure
            // is reported in the message; the stored restore
            // already persisted and is not claimed applied.
            let roots = settings_applet_backends::default_roots();
            let native = key
                .strip_prefix(&format!("ext.{module}."))
                .unwrap_or(&key)
                .to_string();
            let synced = if value.is_some() {
                let overrides = collect_module_overrides(&cfg, module, None);
                settings_applet_backends::sync_module(&roots, module, &overrides)
                    .map(|report| report.suffix())
            } else {
                settings_applet_backends::clear_module_keys(&roots, module, &[native])
                    .map(|report| report.suffix())
            };
            match synced {
                Ok(suffix) => {
                    message.push_str(&format!("; {suffix}"));
                    let runner = crate::settings_backends::SystemRunner {
                        timeout: std::time::Duration::from_secs(20),
                    };
                    if let Some(out) = settings_applet_backends::applet_host_outcome(
                        &roots,
                        module,
                        &runner,
                        crate::settings_personalization::OsKind::current(),
                    ) {
                        message.push_str(&format!("; host: {}", out.message));
                    }
                }
                Err(e) => {
                    message.push_str(&format!(" (backend resync failed: {e})"));
                }
            }
            return Ok(message);
        }
        if is_host_module(module) && module != "apps" {
            if let Some(suffix) = host_write_suffix(module) {
                message.push_str(&suffix);
                return Ok(message);
            }
        }
    }
    if is_backend_write(&key) {
        message.push_str(" (stored only; its backend re-runs on the next confirmed write)");
    }
    Ok(message)
}

/// What the journal can do next, for GUI/Search/CLI affordances.
/// Labels name the next undoable/redoable entry (redacted entries
/// are skipped exactly as `undo`/`redo` skip them, and their
/// values were never stored, so a label cannot leak one).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct JournalStatus {
    pub can_undo: bool,
    pub can_redo: bool,
    pub undo_label: Option<String>,
    pub redo_label: Option<String>,
    /// Entries currently applied (before the cursor).
    pub applied: usize,
}

/// Bounded Debug: forged labels never echo unbounded.
impl std::fmt::Debug for JournalStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalStatus")
            .field("can_undo", &self.can_undo)
            .field("can_redo", &self.can_redo)
            .field(
                "undo_label",
                &self.undo_label.as_deref().map(render_bounded),
            )
            .field(
                "redo_label",
                &self.redo_label.as_deref().map(render_bounded),
            )
            .field("applied", &self.applied)
            .finish()
    }
}

pub fn journal_status_from(
    journal: &crate::settings_change_history::SettingsJournal,
) -> JournalStatus {
    let undo_label = journal.peek_undo().map(|e| e.describe());
    let redo_label = journal.peek_redo().map(|e| match &e.new_value {
        Some(v) => format!("{} set to {}", render_bounded(&e.key), render_bounded(v)),
        None => format!("{} cleared", render_bounded(&e.key)),
    });
    JournalStatus {
        can_undo: undo_label.is_some(),
        can_redo: redo_label.is_some(),
        undo_label,
        redo_label,
        applied: journal.len(),
    }
}

/// Live journal status from disk (bounded load; a missing or
/// planted-oversized journal reads as empty, never an error).
pub fn journal_status() -> JournalStatus {
    journal_status_from(&crate::settings_change_history::SettingsJournal::load_from(
        &journal_file(),
    ))
}

/// Undo the most recent journaled extension write/clear.
pub fn undo_last_ext_write() -> Result<String, String> {
    journal_step(true)
}

/// Redo the most recently undone extension write/clear.
pub fn redo_last_ext_write() -> Result<String, String> {
    journal_step(false)
}

/// Resync applet backends and host pages after a bulk clear
/// (reset-all): `cleared_ext_keys` are the
/// `ext.<module>.<native>` override keys that were removed.
/// Each affected applet-backend module has exactly those keys
/// reverted to defaults, its external consumers re-synced, and
/// its round-2 host executor re-run where one exists. Each
/// affected host-executor page (apps excepted, as in
/// [`clear_override`]) re-runs its page executor against the
/// post-clear document. Returns one honest note per affected
/// module, failures and cleared-but-not-applied host outcomes
/// included by name.
pub fn resync_cleared_applets(cleared_ext_keys: &[String]) -> Vec<String> {
    let runner = crate::settings_backends::SystemRunner {
        timeout: std::time::Duration::from_secs(20),
    };
    resync_cleared_with(
        cleared_ext_keys,
        &settings::load_config_file(),
        &settings_applet_backends::default_roots(),
        &runner,
        crate::settings_personalization::OsKind::current(),
    )
}

/// [`resync_cleared_applets`] with the post-clear document,
/// backend roots, runner and OS injected (tests stay off the
/// real config home and host tools).
fn resync_cleared_with(
    cleared_ext_keys: &[String],
    cfg: &Config,
    roots: &settings_applet_backends::BackendRoots,
    runner: &dyn crate::settings_backends::CommandRunner,
    os: crate::settings_personalization::OsKind,
) -> Vec<String> {
    // Bounded scan, identity-judged keys, duplicates collapsed:
    // a flooded or forged clear list cannot multiply backend
    // resync work or name an unregistered module.
    let mut by_module: Vec<(&str, Vec<String>)> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for key in cleared_ext_keys.iter().take(8192) {
        if !valid_ext_id(key) || !seen.insert(key.as_str()) {
            continue;
        }
        let Some(rest) = key.strip_prefix("ext.") else {
            continue;
        };
        let Some((module, native)) = rest.split_once('.') else {
            continue;
        };
        if !settings_applet_backends::has_backend(module)
            && !(module != "apps" && is_host_module(module))
        {
            continue;
        }
        match by_module.iter_mut().find(|(m, _)| *m == module) {
            Some((_, keys)) => {
                if keys.len() < 4096 {
                    keys.push(native.to_string())
                }
            }
            None => by_module.push((module, vec![native.to_string()])),
        }
    }
    let mut notes = Vec::new();
    for (module, keys) in by_module {
        if settings_applet_backends::has_backend(module) {
            match settings_applet_backends::clear_module_keys(roots, module, &keys) {
                Ok(report) => {
                    let mut note = format!("{module}: {}", report.suffix());
                    if let Some(out) =
                        settings_applet_backends::applet_host_outcome(roots, module, runner, os)
                    {
                        note.push_str(&format!("; host: {}", out.message));
                    }
                    notes.push(note);
                }
                Err(e) => notes.push(format!(
                    "{module:?}: backend resync failed: {e}",
                    module = crate::core::bounded_echo(&module)
                )),
            }
        } else if let Some(resync) = cleared_host_resync(module, cfg, runner, os) {
            notes.push(match resync {
                Ok(note) => note,
                Err(e) => format!("{e}; cleared values are stored-only until the host applies"),
            });
        }
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_page_renders_rows() {
        assert_eq!(PAGES.len(), 36);
        for page in PAGES {
            let rows = module_rows_with(page, &Config::new());
            assert!(!rows.is_empty(), "{} renders no rows", page.module);
            assert!(
                rows.iter().all(|r| r.id.starts_with("ext.")),
                "{} row ids must be ext-prefixed",
                page.module
            );
        }
    }

    #[test]
    fn accessibility_page_is_whole_surface_and_overrides_validate() {
        let page = page_for_module("accessibility").unwrap();
        let rows = module_rows_with(page, &Config::new());
        // Vision/hearing/mobility/agent rows from the model, not the
        // old 14 hardcoded defaults.
        assert!(rows.len() >= 40, "accessibility rows: {}", rows.len());
        for id in [
            "ext.accessibility.vision.magnifier.zoom_pct",
            "ext.accessibility.hearing.audio_balance_pct",
            "ext.accessibility.mobility.dwell_click.dwell_time_ms",
            "ext.accessibility.agent.enabled",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
        // Stepper specs mirror the validated model ranges.
        let spec = stepper_spec("ext.accessibility.vision.text_scale_pct", "100%").unwrap();
        assert_eq!((spec.step, spec.min, spec.max), (5, 80, 225));
        let spec = stepper_spec("ext.accessibility.hearing.audio_balance_pct", "0%").unwrap();
        assert_eq!((spec.step, spec.min, spec.max), (5, -100, 100));

        // Persisted overrides rebuild through the validated types;
        // off-step values are ignored, never clamped.
        let mut cfg = Config::new();
        cfg.set(
            "ext.accessibility.vision.magnifier.zoom_pct",
            ConfigValue::String("400%".into()),
        );
        cfg.set(
            "ext.accessibility.vision.text_scale_pct",
            ConfigValue::String("103%".into()),
        );
        cfg.set(
            "ext.accessibility.hearing.audio_balance_pct",
            ConfigValue::String("-40%".into()),
        );
        cfg.set(
            "ext.accessibility.vision.contrast_mode",
            ConfigValue::String("high".into()),
        );
        let built = build_accessibility(&cfg);
        assert_eq!(built.vision.magnifier.zoom_pct, 400);
        assert_eq!(built.vision.text_scale_pct, 100, "off-step ignored");
        assert_eq!(built.hearing.audio_balance_pct, -40);
        assert_eq!(
            built.vision.contrast_mode,
            settings_accessibility::ContrastMode::High
        );
    }

    #[test]
    fn accessibility_rebuild_fails_closed_on_invalid_combinations() {
        fn cfg_with(pairs: &[(&str, &str)]) -> Config {
            let mut cfg = Config::new();
            for (k, v) in pairs {
                cfg.set(
                    &format!("ext.accessibility.{k}"),
                    ConfigValue::String((*v).into()),
                );
            }
            cfg
        }
        // Agent enabled with a stored default-Allow (no
        // confirmation on record) downgrades to Ask.
        let built = build_accessibility(&cfg_with(&[
            ("agent.enabled", "on"),
            ("agent.default_permission", "allow"),
        ]));
        assert!(built.agent.enabled);
        assert_eq!(
            built.agent.default_permission,
            settings_accessibility::Permission::Ask
        );
        assert!(built.validate().is_ok(), "{:?}", built.validate().err());

        // Flash without visual alerts turns flash off, not the
        // reverse.
        let built = build_accessibility(&cfg_with(&[("hearing.flash_for_alerts", "on")]));
        assert!(!built.hearing.flash_for_alerts);
        assert!(built.validate().is_ok());

        // Magnifier enabled at 100% zoom is a no-op: disabled.
        let built = build_accessibility(&cfg_with(&[
            ("vision.magnifier.enabled", "on"),
            ("vision.magnifier.zoom_pct", "100%"),
        ]));
        assert!(!built.vision.magnifier.enabled);
        assert!(built.validate().is_ok());

        // Mono with a non-zero balance zeroes the balance.
        let built = build_accessibility(&cfg_with(&[
            ("hearing.mono_audio", "on"),
            ("hearing.audio_balance_pct", "40%"),
        ]));
        assert!(built.hearing.mono_audio);
        assert_eq!(built.hearing.audio_balance_pct, 0);
        assert!(built.validate().is_ok());

        // Live captions without captions turns live off.
        let built = build_accessibility(&cfg_with(&[("hearing.live_captions", "on")]));
        assert!(!built.hearing.captions.live_captions);
        assert!(built.validate().is_ok());

        // Filter keys enabled with every delay 0 disables them.
        let built = build_accessibility(&cfg_with(&[("mobility.filter_keys.enabled", "on")]));
        assert!(!built.mobility.filter_keys.enabled);
        assert!(built.validate().is_ok());

        // Core text-scale override is validated, not assigned raw.
        let mut cfg = Config::new();
        cfg.set("accessibility.text_scale_pct", ConfigValue::Integer(103));
        let built = build_accessibility(&cfg);
        // The core model snaps 103 onto the grid (105); the
        // rebuild validates that result instead of assigning the
        // raw stored value unchecked.
        assert_eq!(built.vision.text_scale_pct, 105);
        assert!(built.validate().is_ok());
        let mut cfg = Config::new();
        cfg.set("accessibility.text_scale_pct", ConfigValue::Integer(150));
        let built = build_accessibility(&cfg);
        assert_eq!(
            built.vision.text_scale_pct, 150,
            "on-step core value stands"
        );

        // Benign twin: a valid combination stands exact.
        let built = build_accessibility(&cfg_with(&[
            ("vision.magnifier.enabled", "on"),
            ("vision.magnifier.zoom_pct", "400%"),
            ("hearing.visual_alerts", "on"),
            ("hearing.flash_for_alerts", "on"),
            ("hearing.captions.enabled", "on"),
            ("hearing.live_captions", "on"),
        ]));
        assert!(built.vision.magnifier.enabled);
        assert_eq!(built.vision.magnifier.zoom_pct, 400);
        assert!(built.hearing.flash_for_alerts);
        assert!(built.hearing.captions.live_captions);
        assert!(built.validate().is_ok(), "{:?}", built.validate().err());
    }

    #[test]
    fn network_page_has_scan_and_vpn_backend_buttons() {
        let page = page_for_module("network").unwrap();
        let rows = module_rows_with(page, &Config::new());
        for (id, label) in [
            ("ext.network.network.wifi.scan", "Scan"),
            ("ext.network.network.vpn.connect", "Check"),
        ] {
            let row = rows.iter().find(|r| r.id == id).expect(id);
            assert!(
                matches!(&row.kind, RowKind::Button { label: l, .. } if l == label),
                "{id}: {:?}",
                row.kind
            );
            assert!(is_backend_button(id), "{id}");
        }
        for id in [
            "ext.network.network.ip.v4_mode",
            "ext.network.network.ip.v6_mode",
            "ext.network.network.metered_default",
            "ext.network.network.hotspot.enabled",
        ] {
            assert!(is_backend_write(id), "{id}");
        }
    }

    #[test]
    fn applet_pages_render_native_rows_not_text_dump() {
        // The 17 Control Panel applet model modules render via
        // native rows(): real labels/descriptions, never the
        // serialized-text fallback description.
        for module in [
            "advanced",
            "scheduler",
            "optimize",
            "troubleshooting",
            "storage_spaces",
            "policy",
            "config_editor",
            "color",
            "fonts",
            "charmap",
            "remote",
            "power_plans",
            "phone_modem",
            "graphics_diag",
            "family",
            "explorer_options",
            "speech",
        ] {
            let page = page_for_module(module).unwrap();
            let rows = module_rows_with(page, &Config::new());
            assert!(!rows.is_empty(), "{module} renders no rows");
            assert!(
                rows.iter().all(|r| !r.desc.contains("model default")),
                "{module} still renders the text dump"
            );
        }
    }

    #[test]
    fn category_rows_have_headers_and_unique_ids() {
        for cat in Category::ALL {
            let rows = category_rows(cat);
            let mut ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), rows.len(), "{} duplicate row ids", cat.label());
        }
        // Every category gets at least one extension page except
        // the ones already fully native; check the mapped ones.
        assert!(!category_rows(Category::Display).is_empty());
        assert!(!category_rows(Category::Accessibility).is_empty());
    }

    #[test]
    fn overrides_apply_to_toggles_and_choices() {
        let page = page_for_module("gaming").unwrap();
        let rows = module_rows_with(page, &Config::new());
        let toggle = rows
            .iter()
            .find(|r| matches!(r.kind, RowKind::Toggle { .. }))
            .unwrap()
            .clone();
        let mut cfg = Config::new();
        cfg.set(&override_key(&toggle.id), ConfigValue::String("on".into()));
        let rows = module_rows_with(page, &cfg);
        let after = rows.iter().find(|r| r.id == toggle.id).unwrap();
        assert!(matches!(after.kind, RowKind::Toggle { on: true, .. }));
        assert!(after.desc.contains("stored override"));
    }

    #[test]
    fn search_ranks_label_over_description() {
        let all: Vec<(Category, Row)> = Category::ALL
            .iter()
            .flat_map(|cat| category_rows(*cat).into_iter().map(move |r| (*cat, r)))
            .collect();
        let hits = search("magnifier", &all);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].category, Category::Accessibility);
        assert!(search("", &all).is_empty());
        assert!(search("zzz-no-such-setting", &all).is_empty());
    }

    #[test]
    fn deep_links_round_trip() {
        let link = deep_link(Category::Display, "display.brightness");
        assert_eq!(link, "settings://display/display.brightness");
        let (cat, id) = parse_deep_link(&link).unwrap();
        assert_eq!(cat, Some(Category::Display));
        assert_eq!(id, "display.brightness");
        let (cat, id) = parse_deep_link("input/pointer.speed").unwrap();
        assert_eq!(cat, Some(Category::Accessibility));
        assert_eq!(id, "ext.input.pointer.speed");
        assert_eq!(
            category_for_ext_id("ext.input.pointer.speed"),
            Some(Category::Accessibility)
        );
        assert!(parse_deep_link("").is_none());
        // Canonical slug table shared with --open-settings:
        // every category round-trips through both parsers.
        for cat in Category::ALL {
            let link = deep_link(cat, "probe.row");
            let (parsed_cat, id) = parse_deep_link(&link).unwrap();
            assert_eq!(parsed_cat, Some(cat), "{link}");
            assert_eq!(id, "probe.row");
            let cli = crate::settings_deeplink::parse_settings_deeplink(&link).unwrap();
            assert_eq!(cli.category, cat, "{link}");
            assert_eq!(cli.row.as_deref(), Some("probe.row"));
        }
        // Hostile links are rejected, never guessed into a row.
        for bad in [
            "settings://display/../../etc/passwd",
            "settings://display/a/b",
            "settings://display/display.brightness?x=1",
            "settings://display/display.brightness#frag",
            "settings://display/%2e%2e",
            "settings://display/.hidden",
            "settings://display/trail.",
            "settings://nope/display.brightness",
            "https://example.com/display",
            "display brightness",
            "settings://display\\brightness",
            "..",
            "a..b",
            "%2e%2e",
            "@evil",
            ":evil",
        ] {
            assert!(parse_deep_link(bad).is_none(), "{bad:?} must fail");
        }
        // Scheme case is URI-insensitive in both parsers.
        assert_eq!(
            parse_deep_link("SETTINGS://Display/display.brightness"),
            Some((Some(Category::Display), "display.brightness".into()))
        );
        assert!(parse_deep_link(&"x".repeat(300)).is_none());
        assert!(parse_deep_link(&format!("settings://display/{}", "a".repeat(129))).is_none());
    }

    #[test]
    fn journal_status_labels_skip_redacted_and_track_cursor() {
        use crate::settings_change_history::{ChangeSource, SettingsJournal};
        let mut j = SettingsJournal::new();
        assert_eq!(journal_status_from(&j), JournalStatus::default());
        j.record("ext.gaming.mode", None, Some("on"), ChangeSource::User, 1)
            .unwrap();
        j.record(
            "ext.accounts.password_hint",
            None,
            Some("hunter2"),
            ChangeSource::User,
            2,
        )
        .unwrap();
        let s = journal_status_from(&j);
        assert!(s.can_undo && !s.can_redo && s.applied == 2);
        assert_eq!(s.undo_label.as_deref(), Some("ext.gaming.mode set to on"));
        assert_eq!(j.undo().unwrap().0, "ext.gaming.mode");
        let s = journal_status_from(&j);
        assert!(!s.can_undo && s.can_redo);
        assert_eq!(s.redo_label.as_deref(), Some("ext.gaming.mode set to on"));
        assert!(!format!("{s:?}").contains("hunter2"));
    }

    #[test]
    fn journal_restore_undo_redo_and_planted_key_refusal() {
        use crate::settings_change_history::{ChangeSource, SettingsJournal};
        let mut cfg = Config::new();
        let mut journal = SettingsJournal::new();
        // Confirmed write, then clear, journaled like apply_write
        // and clear_override do.
        journal
            .record("ext.gaming.mode", None, Some("on"), ChangeSource::User, 10)
            .unwrap();
        apply_journal_restore(&mut cfg, "ext.gaming.mode", Some("on")).unwrap();
        journal
            .record("ext.gaming.mode", Some("on"), None, ChangeSource::Reset, 11)
            .unwrap();
        apply_journal_restore(&mut cfg, "ext.gaming.mode", None).unwrap();
        assert_eq!(cfg.get_string("ext.gaming.mode"), None);
        // Undo the clear, then the write, then redo the write.
        let (key, value) = journal.undo().unwrap();
        apply_journal_restore(&mut cfg, &key, value.as_deref()).unwrap();
        assert_eq!(cfg.get_string("ext.gaming.mode"), Some("on"));
        let (key, value) = journal.undo().unwrap();
        apply_journal_restore(&mut cfg, &key, value.as_deref()).unwrap();
        assert_eq!(cfg.get_string("ext.gaming.mode"), None);
        let (key, value) = journal.redo().unwrap();
        apply_journal_restore(&mut cfg, &key, value.as_deref()).unwrap();
        assert_eq!(cfg.get_string("ext.gaming.mode"), Some("on"));
        // A planted journal entry naming a core key is refused:
        // undo can only ever touch extension overrides.
        assert!(apply_journal_restore(&mut cfg, "personalization.theme", Some("dark")).is_err());
        assert_eq!(cfg.get_string("personalization.theme"), None);
    }

    #[test]
    fn text_rows_parse_defaults() {
        let rows = text_rows("input", "# comment\npointer.speed=50\npointer.accel=true\n");
        assert_eq!(rows.len(), 2);
        assert!(matches!(rows[0].kind, RowKind::Info(_)));
        assert!(matches!(rows[1].kind, RowKind::Toggle { on: true, .. }));
        assert_eq!(rows[0].id, "ext.input.pointer.speed");
    }
    #[test]
    fn search_multi_token_keywords_and_accents() {
        let all: Vec<(Category, Row)> = Category::ALL
            .iter()
            .flat_map(|cat| category_rows(*cat).into_iter().map(move |r| (*cat, r)))
            .collect();
        // Keyword synonym from the page registry ("hotspot" is a
        // network keyword, not necessarily a row label).
        assert!(!search("hotspot", &all).is_empty());
        // Multi-token AND: both tokens must match the same row.
        assert!(search("magnifier zzz-nope", &all).is_empty());
        // Accent-folded translated category label.
        assert!(!search("energia", &all).is_empty());
        assert!(!search("PANTALLA", &all).is_empty());
    }

    #[test]
    fn invalid_overrides_are_ignored_not_coerced() {
        let page = page_for_module("gaming").unwrap();
        let rows = module_rows_with(page, &Config::new());
        let toggle = rows
            .iter()
            .find(|r| matches!(r.kind, RowKind::Toggle { on: false, .. }))
            .unwrap()
            .clone();
        for bad in ["yes", "1", "TRUE", ""] {
            let mut cfg = Config::new();
            cfg.set(&override_key(&toggle.id), ConfigValue::String(bad.into()));
            let rows = module_rows_with(page, &cfg);
            let after = rows.iter().find(|r| r.id == toggle.id).unwrap();
            assert!(
                matches!(after.kind, RowKind::Toggle { on: false, .. }),
                "override {bad:?} must not flip the toggle"
            );
            assert!(!after.desc.contains("stored override"));
        }
    }

    #[test]
    fn apply_write_rejects_arbitrary_choice_values() {
        let row = Row {
            id: "ext.gaming.mode".into(),
            label: "Mode".into(),
            desc: String::new(),
            kind: RowKind::Choice {
                options: vec!["On".into(), "Off".into()],
                selected: 0,
            },
        };
        assert!(apply_write(&row, Action::Choice(0), Some("evil")).is_err());
        let stepper = Row {
            id: "ext.gaming.level".into(),
            label: "Level".into(),
            desc: String::new(),
            kind: RowKind::Stepper {
                label: "High".into(),
                frac: 0.8,
            },
        };
        assert!(apply_write(&stepper, Action::Step(1), None).is_err());
    }

    #[test]
    fn dispatch_targets_are_real_writable_core_rows() {
        use crate::settings_display::{
            ConnectorKind, DisplayMode, MonitorId, MonitorInfo, RefreshRate, Resolution,
        };
        let s = settings::Settings::default();
        // `display.resolution` is only a writable Choice when a
        // monitor with enumerated modes exists; with no monitor it
        // is an honest Info stub (asserted below). Give the fixture
        // a real monitor so every dispatch target is checked in its
        // writable form, mirroring `display_bound_to_monitor_modes`.
        let mut snap = settings::Snapshot::default();
        snap.monitors = vec![MonitorInfo {
            id: MonitorId::new("HDMI-A-1"),
            connector: ConnectorKind::Hdmi,
            connected: true,
            display_name: Some("DELL U2723QE".into()),
            manufacturer: Some("DEL".into()),
            modes: vec![
                DisplayMode {
                    resolution: Resolution::new(3840, 2160),
                    refresh: RefreshRate::from_hz(60),
                    preferred: true,
                    interlaced: false,
                },
                DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60)),
            ],
            diagonal_inches: None,
        }];
        // Same conditional-writability pattern: `printers.default`
        // is a Choice only with >1 printer, and `default_apps.*`
        // rows exist only for snapshot roles with candidates.
        snap.printers = vec!["OfficeJet".into(), "LaserJet".into()];
        snap.system_default_printer = Some("OfficeJet".into());
        snap.default_apps = [
            ("browser", "Web browser", "firefox.desktop"),
            ("mail", "Email", "thunderbird.desktop"),
            ("files", "File manager", "crabbyfiles.desktop"),
            ("terminal", "Terminal", "crabby-terminal.desktop"),
        ]
        .into_iter()
        .map(|(role, label, cand)| settings::DefaultAppRole {
            role,
            label,
            candidates: vec![cand.into()],
            ..Default::default()
        })
        .collect();
        let core_rows: Vec<Row> = Category::ALL
            .iter()
            .flat_map(|cat| settings::rows(*cat, &s, &snap))
            .collect();
        // Collect every violation so one run names them all.
        let mut bad: Vec<String> = Vec::new();
        for id in WRITABLE_CORE_IDS {
            match core_rows.iter().find(|r| r.id == *id) {
                None => bad.push(format!("{id} is not a core row")),
                Some(row) if matches!(row.kind, RowKind::Info(_) | RowKind::Button { .. }) => {
                    bad.push(format!("{id} must be writable, got {:?}", row.kind))
                }
                Some(_) => {}
            }
        }
        assert!(bad.is_empty(), "dispatch target violations: {bad:#?}");
        for (ext, core) in CORE_ALIASES {
            assert_eq!(core_dispatch_target(ext), Some(*core));
            assert!(WRITABLE_CORE_IDS.contains(core));
        }
        // Exact-duplicate ext ids dispatch; near-misses do not.
        assert_eq!(
            core_dispatch_target("ext.devices.bluetooth.enabled"),
            Some("bluetooth.enabled")
        );
        assert_eq!(
            core_dispatch_target("ext.personalization.personalization.accent"),
            Some("personalization.accent")
        );
        assert_eq!(core_dispatch_target("ext.gaming.mode"), None);
        assert_eq!(core_dispatch_target("ext.devices.bluetooth.scan"), None);
        assert_eq!(core_dispatch_target("display.brightness"), None);
        // Honest degradation: with no monitor/modes the resolution
        // row still exists but is an Info stub, never a fake
        // writable Choice with invented options. It stays in
        // WRITABLE_CORE_IDS so dispatch works when hardware appears.
        let bare: Vec<Row> = Category::ALL
            .iter()
            .flat_map(|cat| settings::rows(*cat, &s, &settings::Snapshot::default()))
            .collect();
        let res = bare.iter().find(|r| r.id == "display.resolution").unwrap();
        assert!(
            matches!(res.kind, RowKind::Info(_)),
            "no-monitor resolution must be Info, got {:?}",
            res.kind
        );
        let printer = bare.iter().find(|r| r.id == "printers.default").unwrap();
        assert!(
            matches!(printer.kind, RowKind::Info(_)),
            "no-printer default must be Info, got {:?}",
            printer.kind
        );
        assert!(
            !bare
                .iter()
                .any(|r| r.id.starts_with("default_apps.") && r.id != "default_apps.reset"),
            "no snapshot roles means no default-app rows, not fake ones"
        );
        // notifications.dnd is unconditional: a real core toggle
        // even on a bare snapshot.
        let dnd = bare.iter().find(|r| r.id == "notifications.dnd").unwrap();
        assert!(matches!(dnd.kind, RowKind::Toggle { .. }), "{:?}", dnd.kind);
    }

    #[test]
    fn dispatched_rows_show_core_value_not_model_default() {
        // A stored override must not shadow the core value, and
        // the confirmation copy must name the backend.
        let mut cfg = Config::new();
        cfg.set("bluetooth.enabled", ConfigValue::Bool(false));
        cfg.set(
            "ext.devices.bluetooth.enabled",
            ConfigValue::String("on".into()),
        );
        let page = page_for_module("devices").unwrap();
        let rows = module_rows_with(page, &cfg);
        if let Some(row) = rows
            .iter()
            .find(|r| r.id == "ext.devices.bluetooth.enabled")
        {
            assert!(
                matches!(row.kind, RowKind::Toggle { on: false, .. }),
                "core value (off) wins over override/model default: {:?}",
                row.kind
            );
            let conf = confirmation_for(row, Action::Toggle);
            assert!(conf.body.contains("bluetooth.enabled"), "{}", conf.body);
            assert_eq!(conf.confirm_label, "Apply");
        }
        // Non-dispatched rows on non-host pages keep the
        // stored-only honesty copy. (Gaming is a host page
        // now, so it no longer serves as the example.)
        let stored = Row {
            id: "ext.network.mode".into(),
            label: "Mode".into(),
            desc: String::new(),
            kind: RowKind::Toggle {
                on: false,
                locked: false,
            },
        };
        let conf = confirmation_for(&stored, Action::Toggle);
        assert!(conf.body.contains("No system backend"), "{}", conf.body);
        assert_eq!(conf.confirm_label, "Store");
    }
    #[test]
    fn leap6_core_overlay_uses_real_snapshot_for_conditional_rows() {
        use crate::settings_display::{
            ConnectorKind, DisplayMode, MonitorId, MonitorInfo, RefreshRate, Resolution,
        };
        // Stored core preference: 1920x1080.
        let mut cfg = Config::new();
        cfg.set(
            "display.resolution",
            ConfigValue::String("1920x1080".into()),
        );
        let ext_row = || Row {
            id: "ext.display.display.resolution".into(),
            label: "Resolution".into(),
            desc: String::new(),
            kind: RowKind::Choice {
                options: vec!["3840x2160".into(), "1920x1080".into()],
                selected: 0,
            },
        };
        assert_eq!(
            core_dispatch_target("ext.display.display.resolution"),
            Some("display.resolution")
        );
        // Bare snapshot: core row is an honest Info stub, so the
        // overlay leaves the extension row untouched.
        let mut row = ext_row();
        apply_core_overlay(&cfg, &settings::Snapshot::default(), &mut row);
        assert!(matches!(row.kind, RowKind::Choice { selected: 0, .. }));
        // Real snapshot with a monitor: the conditionally-writable
        // core row exists and its stored value wins.
        let mut snap = settings::Snapshot::default();
        snap.monitors = vec![MonitorInfo {
            id: MonitorId::new("HDMI-A-1"),
            connector: ConnectorKind::Hdmi,
            connected: true,
            display_name: None,
            manufacturer: None,
            modes: vec![
                DisplayMode {
                    resolution: Resolution::new(3840, 2160),
                    refresh: RefreshRate::from_hz(60),
                    preferred: true,
                    interlaced: false,
                },
                DisplayMode::new(Resolution::new(1920, 1080), RefreshRate::from_hz(60)),
            ],
            diagonal_inches: None,
        }];
        let mut row = ext_row();
        apply_core_overlay(&cfg, &snap, &mut row);
        assert!(
            matches!(row.kind, RowKind::Choice { selected: 1, .. }),
            "core value from real snapshot must overlay: {:?}",
            row.kind
        );
        assert!(row.desc.contains("core backend"), "{}", row.desc);
    }

    #[test]
    fn category_rows_with_injected_config_overlays_dispatched_rows() {
        // Public composition path (agent facade / search verb):
        // cfg injected, snapshot plumbed, dispatched ext row
        // shows the core value, not the stored override or the
        // model default.
        let mut cfg = Config::new();
        cfg.set("bluetooth.enabled", ConfigValue::Bool(false));
        cfg.set(
            "ext.devices.bluetooth.enabled",
            ConfigValue::String("on".into()),
        );
        let page = page_for_module("devices").unwrap();
        let rows = category_rows_with(page.category, &cfg, &settings::Snapshot::default());
        let row = rows
            .iter()
            .find(|r| r.id == "ext.devices.bluetooth.enabled")
            .expect("devices page renders the dispatched bluetooth row");
        assert!(
            matches!(row.kind, RowKind::Toggle { on: false, .. }),
            "core value (off) wins through category_rows_with: {:?}",
            row.kind
        );
        assert!(row.desc.contains("core backend"), "{}", row.desc);
    }

    #[test]
    fn host_pages_have_apply_button_and_confirmation() {
        for module in HOST_MODULES {
            let page = page_for_module(module).unwrap();
            let rows = module_rows_with(page, &Config::new());
            let apply = rows
                .iter()
                .find(|r| is_host_button_id(&r.id))
                .unwrap_or_else(|| panic!("{module} page has no host apply button"));
            assert!(
                matches!(apply.kind, RowKind::Button { .. }),
                "{module}: {:?}",
                apply.kind
            );
            let conf = confirmation_for(apply, Action::Press);
            assert!(
                conf.body.contains("host") || conf.body.contains("package manager"),
                "{module} confirmation: {}",
                conf.body
            );
        }
        // Destructive buttons are danger-gated.
        let storage = module_rows_with(page_for_module("storage").unwrap(), &Config::new());
        let cleanup = storage
            .iter()
            .find(|r| r.id == "ext.storage.host.cleanup_now")
            .expect("storage cleanup button");
        assert!(matches!(cleanup.kind, RowKind::Button { danger: true, .. }));
        assert!(confirmation_for(cleanup, Action::Press).danger);
        let apps = module_rows_with(page_for_module("apps").unwrap(), &Config::new());
        for id in [
            "ext.apps.host.apply_defaults",
            "ext.apps.host.apply_startup",
            "ext.apps.uninstall.target",
            "ext.apps.uninstall.run",
        ] {
            assert!(apps.iter().any(|r| r.id == id), "apps page missing {id}");
        }
        let uninstall = apps
            .iter()
            .find(|r| r.id == "ext.apps.uninstall.run")
            .unwrap();
        assert!(matches!(
            uninstall.kind,
            RowKind::Button { danger: true, .. }
        ));
    }

    #[test]
    fn host_write_confirmation_says_applies_to_host() {
        let page = page_for_module("privacy_security").unwrap();
        let rows = module_rows_with(page, &Config::new());
        // privacy.camera itself is core-dispatched; use a
        // non-dispatched host row for the host-write wording.
        let camera = rows
            .iter()
            .find(|r| r.id == "ext.privacy_security.diagnostics.local_reports")
            .expect("privacy diagnostics row");
        let conf = confirmation_for(camera, Action::Toggle);
        assert!(
            conf.body.contains("applies the whole page to the host"),
            "{}",
            conf.body
        );
        assert_eq!(conf.confirm_label, "Apply");
    }

    #[test]
    fn flatten_config_strings_walks_nested_overrides() {
        let mut cfg = Config::new();
        cfg.set("ext.input.pointer.accel", ConfigValue::String("off".into()));
        cfg.set(
            "ext.input.keyboard.repeat",
            ConfigValue::String("on".into()),
        );
        cfg.set("privacy.camera", ConfigValue::Bool(true));
        let flat = flatten_config_strings(&cfg, "ext.input");
        assert_eq!(flat.len(), 2, "{flat:?}");
        assert!(flat.contains(&("ext.input.pointer.accel".into(), "off".into())));
        let overrides = module_overrides(&cfg, "input");
        assert_eq!(overrides.len(), 2, "{overrides:?}");
    }

    #[test]
    fn host_apply_outcome_reconstructs_from_overrides() {
        use crate::settings_backends::{HostStatus, MockRunner};
        use crate::settings_personalization::OsKind;
        // Privacy: core camera on + ext activity on must reach
        // the executor (GNOME disable-camera=false read back).
        let mut cfg = Config::new();
        cfg.set("privacy.camera", ConfigValue::Bool(true));
        cfg.set(
            "ext.privacy_security.activity.enabled",
            ConfigValue::String("on".into()),
        );
        let mock = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.privacy",
                    "disable-camera",
                    "false",
                ],
                crate::settings_backends::CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.privacy",
                    "disable-camera",
                ],
                crate::settings_backends::CommandOutput::ok("false\n"),
            );
        let out = host_apply_outcome("privacy_security", &cfg, &mock, OsKind::Linux).unwrap();
        assert!(
            out.message.contains("camera"),
            "camera leg named: {}",
            out.message
        );
        assert_ne!(out.status, HostStatus::Refused);
        // Unknown module: no executor, honestly None.
        assert!(host_apply_outcome("nope", &cfg, &mock, OsKind::Linux).is_none());
        // Every host module produces an outcome on an unknown OS
        // (refused by name, never a fake success).
        for module in HOST_MODULES {
            let out = host_apply_outcome(module, &Config::new(), &MockRunner::new(), OsKind::Other)
                .unwrap_or_else(|| panic!("{module} outcome"));
            assert!(
                matches!(out.status, HostStatus::Refused | HostStatus::Partial),
                "{module} on Other OS: {:?} {}",
                out.status,
                out.message
            );
            assert!(!out.applied(), "{module} must not claim applied");
        }
    }

    #[test]
    fn non_applet_host_modules_are_wired_into_registry() {
        // The nine round-2 pages are host modules here, not
        // just in the applet-backends dispatch: header text,
        // apply button and write confirmation all say the page
        // applies to the host.
        for module in settings_applet_backends::NON_APPLET_HOST_EXECUTOR_MODULES {
            assert!(is_host_module(module), "{module} must be a host module");
            let page = page_for_module(module).unwrap();
            assert!(
                header(page).desc.contains("apply to the host"),
                "{module} header: {}",
                header(page).desc
            );
            let rows = module_rows_with(page, &Config::new());
            let apply = rows
                .first()
                .unwrap_or_else(|| panic!("{module} renders no rows"));
            assert_eq!(apply.id, host_apply_row_id(module), "{module} apply row");
            assert!(is_host_button_id(&apply.id), "{module}");
            let conf = confirmation_for(apply, Action::Press);
            assert!(conf.body.contains("host"), "{module}: {}", conf.body);
            assert_eq!(conf.confirm_label, "Apply", "{module}");
            assert!(!conf.danger, "{module} apply must not be danger-gated");
            // A plain stored row (not core-dispatched, not a
            // row-backend write) confirms as a whole-page host
            // apply, matching what apply_write now runs.
            let plain = rows.iter().find(|r| {
                core_dispatch_target(&r.id).is_none()
                    && !is_backend_write(&r.id)
                    && !is_host_button_id(&r.id)
                    && matches!(
                        r.kind,
                        RowKind::Toggle { locked: false, .. }
                            | RowKind::Choice { .. }
                            | RowKind::Stepper { .. }
                    )
            });
            if let Some(row) = plain {
                let action = match row.kind {
                    RowKind::Toggle { .. } => Action::Toggle,
                    RowKind::Choice { .. } => Action::Choice(0),
                    _ => Action::Step(1),
                };
                let conf = confirmation_for(row, action);
                assert!(
                    conf.body.contains("applies the whole page to the host"),
                    "{module} {}: {}",
                    row.id,
                    conf.body
                );
            }
        }
        // No host module is left without an executor, and no
        // executor module is left unwired.
        assert_eq!(HOST_MODULES.len(), 17);
        for module in HOST_MODULES {
            assert!(page_for_module(module).is_some(), "{module} page");
        }
    }

    #[test]
    fn host_apply_outcome_dispatches_non_applet_pages_fail_closed() {
        use crate::settings_backends::{HostStatus, MockRunner};
        use crate::settings_personalization::OsKind;
        // Accounts reconstruction reaches the executor through
        // the registry entry point.
        let mut cfg = Config::new();
        cfg.set(
            "ext.accounts.accounts.signin.require_on_wake",
            ConfigValue::String("off".into()),
        );
        let mock = MockRunner::new();
        let out = host_apply_outcome("accounts", &cfg, &mock, OsKind::Linux).unwrap();
        assert!(
            mock.calls()
                .iter()
                .any(|argv| argv.join(" ").contains("lock-enabled false")),
            "accounts leg attempted: {:?} {}",
            mock.calls(),
            out.message
        );
        // Corrupt override: refused by name, no host command
        // runs — the fail-closed leg survives the wiring.
        let mut cfg = Config::new();
        cfg.set(
            "ext.gaming.gaming.game_mode.enabled",
            ConfigValue::String("banana".into()),
        );
        let mock = MockRunner::new();
        let out = host_apply_outcome("gaming", &cfg, &mock, OsKind::Linux).unwrap();
        assert_eq!(out.status, HostStatus::Refused, "{}", out.message);
        assert!(!out.any_applied());
        assert!(mock.calls().is_empty(), "{:?}", mock.calls());
        assert!(out.message.contains("banana"), "{}", out.message);
    }

    #[test]
    fn cleared_host_pages_resync_and_report_refusals() {
        use crate::settings_backends::{CommandOutput, MockRunner};
        use crate::settings_personalization::OsKind;
        // Partial success: accounts lock leg applies (stubbed
        // gsettings set + read-back), refused legs stay named.
        let mut cfg = Config::new();
        cfg.set("accounts.require_password_on_wake", ConfigValue::Bool(true));
        let mock = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.screensaver",
                    "lock-enabled",
                    "true",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.screensaver",
                    "lock-enabled",
                ],
                CommandOutput::ok("true\n"),
            );
        let note = cleared_host_resync("accounts", &cfg, &mock, OsKind::Linux)
            .expect("accounts resyncs")
            .expect("one leg applied");
        assert!(note.contains("accounts: host:"), "{note}");
        // No leg applied (unknown OS): error, never a claimed
        // revert.
        let err = cleared_host_resync("sound", &Config::new(), &MockRunner::new(), OsKind::Other)
            .expect("sound resyncs")
            .expect_err("nothing applied on Other OS");
        assert!(err.contains("did not apply"), "{err}");
        // Apps and non-host pages have no page executor to
        // re-run after a clear.
        assert!(cleared_host_resync("apps", &cfg, &MockRunner::new(), OsKind::Linux).is_none());
        assert!(cleared_host_resync("network", &cfg, &MockRunner::new(), OsKind::Linux).is_none());
    }

    #[test]
    fn resync_cleared_includes_host_pages_once() {
        use crate::settings_backends::MockRunner;
        use crate::settings_personalization::OsKind;
        let roots = settings_applet_backends::BackendRoots {
            state_dir: std::env::temp_dir().join("crabby-registry-resync-test-state"),
            config_home: std::env::temp_dir().join("crabby-registry-resync-test-config"),
        };
        let cleared = vec![
            "ext.gaming.gaming.game_mode.enabled".to_string(),
            "ext.gaming.gaming.captures.enabled".to_string(),
            "ext.apps.agent.enabled".to_string(),
            "ext.network.network.wifi_enabled".to_string(),
            "personalization.theme".to_string(),
        ];
        // Gaming defaults on Linux attempt nothing (game mode
        // off refuses by name): one note, honestly
        // cleared-but-not-applied; apps/network/core keys plan
        // no resync.
        let notes = resync_cleared_with(
            &cleared,
            &Config::new(),
            &roots,
            &MockRunner::new(),
            OsKind::Linux,
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with("gaming:"), "{notes:?}");
        assert!(notes[0].contains("did not apply"), "{notes:?}");
        assert!(notes[0].contains("stored-only"), "{notes:?}");
    }

    #[test]
    fn notifications_host_outcome_runs_banners_leg() {
        // Lane-5 leg proof, through main's non-applet dispatch:
        // banners off must reach the GNOME leg by name.
        use crate::settings_backends::{CommandOutput, MockRunner};
        use crate::settings_personalization::OsKind;
        let mut cfg = Config::new();
        cfg.set(
            "ext.notifications.global.banners_enabled",
            ConfigValue::String("off".into()),
        );
        let mock = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.desktop.notifications",
                    "show-banners",
                    "false",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.desktop.notifications",
                    "show-banners",
                ],
                CommandOutput::ok("false\n"),
            );
        let out = host_apply_outcome("notifications", &cfg, &mock, OsKind::Linux).unwrap();
        assert!(
            mock.calls()
                .iter()
                .any(|c| c.join(" ").contains("show-banners false")),
            "banners leg ran: {:?}",
            mock.calls()
        );
        assert!(out.message.contains("banners"), "{}", out.message);
    }

    #[test]
    fn host_apply_button_labels_localize() {
        let mut cfg = Config::new();
        cfg.set("time.language", ConfigValue::String("es".into()));
        let page = page_for_module("input").unwrap();
        let rows = module_rows_with(page, &cfg);
        let apply = rows
            .iter()
            .find(|r| r.id == "ext.input.host.apply")
            .expect("input apply button");
        assert_eq!(apply.label, "Aplicar al sistema ahora");
    }
    #[test]
    fn chunk3_admin_applet_rows_are_danger_and_say_confirmation() {
        let page = page_for_module("control_applets").unwrap();
        let rows = module_rows_with(page, &Config::new());
        for id in [
            "ext.control_applets.services",
            "ext.control_applets.credential-manager",
            "ext.control_applets.device-manager",
        ] {
            let row = rows
                .iter()
                .find(|r| r.id == id)
                .unwrap_or_else(|| panic!("{id}"));
            match &row.kind {
                RowKind::Button { danger, .. } => assert!(*danger, "{id} must be danger"),
                other => panic!("{id}: {other:?}"),
            }
            assert!(row.desc.contains("confirmation"), "{id}: {}", row.desc);
        }
        let display = rows
            .iter()
            .find(|r| r.id == "ext.control_applets.display")
            .unwrap();
        match &display.kind {
            RowKind::Button { danger, .. } => assert!(!danger),
            other => panic!("display: {other:?}"),
        }
    }

    #[test]
    fn chunk3_graphics_diag_rows_not_probed_not_zero() {
        let page = page_for_module("graphics_diag").unwrap();
        let rows = module_rows_with(page, &Config::new());
        assert_eq!(rows.len(), 7);
        for row in &rows {
            match &row.kind {
                RowKind::Info(v) => assert_eq!(v, "not probed", "{}", row.id),
                other => panic!("{}: {other:?}", row.id),
            }
            assert!(row.desc.contains("Not probed"), "{}", row.id);
        }
    }

    #[test]
    fn chunk3_parse_deep_link_unified_spellings() {
        assert_eq!(
            parse_deep_link("settings://display/display.brightness"),
            Some((Some(Category::Display), "display.brightness".into()))
        );
        assert_eq!(
            parse_deep_link("crabby-settings://notifications"),
            Some((Some(Category::Sound), "ext.notifications.__header".into()))
        );
        assert_eq!(
            parse_deep_link("system.display"),
            Some((Some(Category::Display), "ext.display.__header".into()))
        );
        assert_eq!(
            parse_deep_link("settings://startup/startup.entry:foo.desktop"),
            Some((Some(Category::Startup), "startup.entry:foo.desktop".into()))
        );
        assert_eq!(
            parse_deep_link("display.brightness"),
            Some((None, "display.brightness".into()))
        );
        assert_eq!(parse_deep_link("https://example.com/display"), None);
        // deep_link slug is the canonical deeplink slug.
        assert_eq!(
            deep_link(Category::TimeLanguage, "time.language"),
            "settings://time-language/time.language"
        );
    }

    #[test]
    fn stepper_specs_cover_native_units_and_ranges() {
        // Non-percent native steppers write real values.
        assert_eq!(
            stepper_write_value("ext.multitasking.snap.hover_delay_ms", "500 ms", 1).as_deref(),
            Some("600 ms")
        );
        assert_eq!(
            stepper_write_value("ext.multitasking.snap.gap_px", "8 px", -1).as_deref(),
            Some("6 px")
        );
        assert_eq!(
            stepper_write_value("ext.time_language.keyboard.repeat_rate_per_sec", "30/s", 1)
                .as_deref(),
            Some("35/s")
        );
        // Percent ranges outside 0..=100 clamp natively, not to 100.
        assert_eq!(
            stepper_write_value("ext.time_language.speech.tts_rate_pct", "100%", 1).as_deref(),
            Some("110%")
        );
        assert_eq!(
            stepper_write_value("ext.time_language.speech.tts_rate_pct", "200%", 1).as_deref(),
            Some("200%")
        );
        assert_eq!(
            stepper_write_value("ext.multitasking.tiling.master_ratio_pct", "80%", 1).as_deref(),
            Some("80%")
        );
        // Unknown percent stepper keeps historic behaviour;
        // numberless label refuses.
        assert_eq!(
            stepper_write_value("ext.gaming.level", "50%", 1).as_deref(),
            Some("55%")
        );
        assert_eq!(stepper_write_value("ext.gaming.level", "High", 1), None);
        // Overlay shows stored non-percent values; out-of-range
        // stored values are ignored, never pegged.
        let mut r = Row {
            id: "ext.multitasking.snap.hover_delay_ms".into(),
            label: "Hover delay".into(),
            desc: String::new(),
            kind: RowKind::Stepper {
                label: "500 ms".into(),
                frac: 0.25,
            },
        };
        apply_value(&mut r, "600 ms", "stored override");
        assert!(matches!(&r.kind, RowKind::Stepper { label, .. } if label == "600 ms"));
        apply_value(&mut r, "99999 ms", "stored override");
        assert!(
            matches!(&r.kind, RowKind::Stepper { label, .. } if label == "600 ms"),
            "out-of-range override must not peg the stepper"
        );
        // Replay uses native step size: 500 -> 800 ms is 3 steps
        // of 100, not 60 steps of 5.
        let rows = vec![Row {
            id: "snap.hover_delay_ms".into(),
            label: "Hover delay".into(),
            desc: String::new(),
            kind: RowKind::Stepper {
                label: "500 ms".into(),
                frac: 0.25,
            },
        }];
        let mut steps = Vec::new();
        replay_overrides(
            &rows,
            &[("snap.hover_delay_ms".into(), "800 ms".into())],
            |id, action| steps.push((id.to_string(), action)),
        );
        assert_eq!(steps, vec![("snap.hover_delay_ms".into(), Action::Step(3))]);
    }
}
#[cfg(test)]
mod proof13_tests {
    use super::*;

    #[test]
    fn proof13_stepper_write_forged_label_does_not_overflow() {
        assert_eq!(
            stepper_write_value("ext.test.level", "9223372036854775807%", 1).as_deref(),
            Some("100%")
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;

    #[test]
    fn proof19_text_overlay_newline_cannot_smuggle_second_setting() {
        // One stored override with an embedded newline
        // appended a second key=value line, flipping a
        // different setting than the row that was confirmed.
        let mut cfg = Config::new();
        cfg.set(
            "ext.input.zzz",
            ConfigValue::String("1\nagent.enabled=true".into()),
        );
        assert!(
            !build_input(&cfg).agent.enabled,
            "newline override smuggled agent.enabled"
        );
        let overlaid = text_overlay(
            "agent.enabled=false\n",
            &[("zzz".into(), "1\nagent.enabled=true".into())],
        );
        assert!(
            !overlaid.contains("zzz=1\nagent.enabled=true"),
            "overlay kept injected line: {overlaid:?}"
        );
    }

    #[test]
    fn proof19_search_duplicate_tokens_do_not_crowd_out_real_token() {
        // 16 copies of one token filled the token cap and
        // the 17th (distinct, non-matching) token was
        // dropped, breaking multi-token AND.
        let all: Vec<(Category, Row)> = Category::ALL
            .iter()
            .flat_map(|cat| category_rows(*cat).into_iter().map(move |r| (*cat, r)))
            .collect();
        let query = format!("{}zzz-nope", "magnifier ".repeat(16));
        assert!(search(&query, &all).is_empty(), "AND token crowded out");
        let query = format!("{}magnifier", "magnifier ".repeat(16));
        assert!(!search(&query, &all).is_empty(), "dupes broke search");
    }

    #[test]
    fn chief2341_search_token_bounds_and_caches() {
        let all: Vec<(Category, Row)> = Category::ALL
            .iter()
            .flat_map(|cat| category_rows(*cat).into_iter().map(move |r| (*cat, r)))
            .collect();
        // Combining-mark-only tokens fold away and do not
        // consume the 4096-token cap or crowd out the real
        // token after them.
        let query = format!("{} magnifier", "\u{301} ".repeat(5000));
        assert!(!search(&query, &all).is_empty());
        // A token past the folded bound cannot match any
        // field: empty, not a broader search.
        let query = format!("magnifier {}", "x".repeat(5000));
        assert!(search(&query, &all).is_empty());
        // Category-label and keyword matches still land
        // through the per-search caches.
        assert!(!search("wifi", &all).is_empty());
        assert!(!search("pantalla", &all).is_empty());
    }
}

#[cfg(test)]
mod chief0741_tests {
    use super::*;

    #[test]
    fn chief0741_text_overlay_index_semantics() {
        // Duplicate default lines: only the first is replaced
        // and translated against. Unknown keys append in
        // override order; a repeated unknown override then
        // replaces its own appended line. Bool/percent/slug
        // translation unchanged at scale.
        let mut overrides: Vec<(String, String)> = (0..20_000)
            .map(|i| (format!("unknown{i}"), "x".to_string()))
            .collect();
        overrides.push(("enabled".into(), "on".into()));
        overrides.push(("level".into(), "50%".into()));
        overrides.push(("dock_pos".into(), "Top left".into()));
        overrides.push(("unknown0".into(), "y".into()));
        overrides.push(("bad key".into(), "z".into()));
        let out = text_overlay(
            "enabled=false\nenabled=false\nlevel=10\ndock_pos=bottom_left",
            &overrides,
        );
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], "enabled=true");
        assert_eq!(lines[1], "enabled=false");
        assert_eq!(lines[2], "level=50");
        assert_eq!(lines[3], "dock_pos=top_left");
        assert_eq!(lines[4], "unknown0=y");
        assert_eq!(lines[5], "unknown1=x");
        assert_eq!(lines.len(), 4 + 20_000);
        assert!(!out.contains("bad key"));
    }
}

#[cfg(test)]
mod chief1011_tests {
    use super::*;

    fn toggle(id: &str, on: bool, locked: bool) -> Row {
        Row {
            id: id.into(),
            label: id.into(),
            desc: String::new(),
            kind: RowKind::Toggle { on, locked },
        }
    }

    #[test]
    fn chief1011_replay_overrides_first_row_wins() {
        // Duplicate row ids: the first row is the one replay
        // judges against, exactly as the old linear `find`
        // did. First row already on + stored "on" = no toggle,
        // even though the duplicate row is off; first row
        // locked = no toggle even though the duplicate is not.
        let rows = vec![
            toggle("wifi", true, false),
            toggle("wifi", false, false),
            toggle("bt", false, true),
            toggle("bt", false, false),
            toggle("gps", false, false),
        ];
        let mut applied = Vec::new();
        replay_overrides(
            &rows,
            &[
                ("wifi".into(), "on".into()),
                ("bt".into(), "on".into()),
                ("gps".into(), "on".into()),
                ("unknown".into(), "on".into()),
            ],
            |id, action| applied.push((id.to_string(), action)),
        );
        assert_eq!(applied, vec![("gps".to_string(), Action::Toggle)]);
        // Empty overrides consult nothing and apply nothing.
        let mut applied = Vec::new();
        replay_overrides(&rows, &[], |id, action| {
            applied.push((id.to_string(), action))
        });
        assert!(applied.is_empty());
        // Empty overrides leave overlay text normalised only.
        assert_eq!(text_overlay("a=1\nb=2\n", &[]), "a=1\nb=2");
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_overlay_rejects_padded_and_equals_keys() {
        // Registry overlay validates keys before indexing
        // (Remy #2356 note): padded/'=' keys never append,
        // so they cannot become findable later either.
        let out = text_overlay(
            "a=1",
            &[
                (" b ".into(), "2".into()),
                ("c=d".into(), "3".into()),
                ("b".into(), "4".into()),
                ("b".into(), "5".into()),
            ],
        );
        assert_eq!(out, "a=1\nb=5");
    }
}

// ---------- registry coverage / drift digest (scope bundle) ----------
//
// Pure, non-visual planning surface: one bounded digest over the
// static page registry plus a caller-supplied list of stored
// override ids (e.g. flattened `ext.*` config keys). It never
// writes config, never applies a host leg, and never echoes
// caller text back: unknown or malformed override ids are
// counted, not named, and the only names in the output are the
// registry's own static module slugs and category labels.
// Forged/oversized input fails closed: the scan is capped
// before any per-entry work beyond a length check, duplicates
// collapse into a count, and truncation is reported rather
// than silently judging a prefix as the whole.

/// Hard cap on override ids judged by
/// [`plan_registry_coverage_digest`]. A real settings file
/// holds at most a few hundred extension overrides; anything
/// past this is a flood and is counted as truncated.
pub const MAX_REGISTRY_DIGEST_SCAN: usize = 4096;

/// Hard cap on one override id's byte length. Longer entries
/// are malformed by construction (module slug + native id)
/// and are counted without being scanned further.
pub const MAX_REGISTRY_OVERRIDE_ID_BYTES: usize = 256;

/// Bounded per-category page counts, in [`Category::ALL`]
/// order. Labels are the shell's static category labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryCategoryCoverage {
    pub category_label: &'static str,
    pub pages: usize,
    pub host_pages: usize,
}

/// Coverage + drift digest for the settings page registry.
/// Counts and static names only; see module note above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryCoverageDigest {
    pub total_pages: usize,
    pub host_pages: usize,
    pub stored_only_pages: usize,
    pub categories_total: usize,
    pub categories_covered: usize,
    pub empty_categories: Vec<&'static str>,
    pub duplicate_modules: usize,
    pub per_category: Vec<RegistryCategoryCoverage>,
    /// Static module slugs of host pages, registry order.
    pub host_modules: Vec<&'static str>,
    /// Override ids judged (after the scan cap).
    pub overrides_scanned: usize,
    /// Distinct override ids naming a registered module.
    pub overrides_known: usize,
    /// Distinct override ids naming no registered module.
    /// Counted only; the ids themselves are never echoed.
    pub overrides_unknown_module: usize,
    /// Entries refused as malformed (not `ext.<module>.<id>`,
    /// oversized, or carrying control/whitespace characters).
    pub overrides_malformed: usize,
    /// Repeat occurrences of an already-seen override id.
    pub overrides_duplicate: usize,
    /// Registered modules carrying at least one known override.
    pub modules_with_overrides: usize,
    /// True when the input exceeded the scan cap, so the
    /// override counts describe a prefix, not the whole list.
    pub truncated: bool,
}

impl RegistryCoverageDigest {
    /// The registry itself is structurally sound: no duplicate
    /// module slugs and every host module is a registered page.
    /// (Empty categories are coverage information, not a fault:
    /// some core categories legitimately have no extension page.)
    pub fn registry_sound(&self) -> bool {
        self.duplicate_modules == 0 && self.host_pages <= self.total_pages
    }

    /// No drift between stored overrides and the registry:
    /// nothing unknown, malformed, duplicated, or truncated.
    pub fn drift_free(&self) -> bool {
        !self.truncated
            && self.overrides_unknown_module == 0
            && self.overrides_malformed == 0
            && self.overrides_duplicate == 0
    }

    /// Host share of registered pages, tenths of a percent,
    /// integer math with saturating inputs.
    pub fn host_pct_tenths(&self) -> u32 {
        if self.total_pages == 0 {
            return 0;
        }
        ((self.host_pages as u128 * 1000) / self.total_pages as u128).min(1000) as u32
    }

    /// One-line counts-only summary for a status surface.
    pub fn summary(&self) -> String {
        format!(
            "{} page(s), {} host, {} stored-only, {}/{} categories covered, \
             {} known override(s) across {} module(s), {} unknown, \
             {} malformed, {} duplicate{}",
            self.total_pages,
            self.host_pages,
            self.stored_only_pages,
            self.categories_covered,
            self.categories_total,
            self.overrides_known,
            self.modules_with_overrides,
            self.overrides_unknown_module,
            self.overrides_malformed,
            self.overrides_duplicate,
            if self.truncated { ", truncated" } else { "" },
        )
    }
}

/// Extract the module slug from an `ext.<module>.<native-id>`
/// override id, or `None` when malformed. Judged on the whole
/// entry before any slicing; no allocation, no echo.
fn override_module(id: &str) -> Option<&str> {
    if id.len() > MAX_REGISTRY_OVERRIDE_ID_BYTES {
        return None;
    }
    if id.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let rest = id.strip_prefix("ext.")?;
    let (module, native) = rest.split_once('.')?;
    if module.is_empty() || native.is_empty() {
        return None;
    }
    if !module
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    // Native identity judged whole: Cf/invisible, separator,
    // assignment, or punctuation-only segments are malformed,
    // never counted as a known override.
    if !native.split('.').all(valid_id_segment) {
        return None;
    }
    Some(module)
}

/// Build the coverage/drift digest. Planning only: reads the
/// static registry and the supplied override id list, mutates
/// nothing, and bounds every scan (see caps above).
pub fn plan_registry_coverage_digest(override_ids: &[String]) -> RegistryCoverageDigest {
    use std::collections::BTreeSet;

    let mut seen_modules: BTreeSet<&'static str> = BTreeSet::new();
    let mut duplicate_modules = 0usize;
    let mut host_modules: Vec<&'static str> = Vec::new();
    for page in PAGES {
        if !seen_modules.insert(page.module) {
            duplicate_modules = duplicate_modules.saturating_add(1);
        }
        if is_host_module(page.module) {
            host_modules.push(page.module);
        }
    }

    let mut per_category: Vec<RegistryCategoryCoverage> = Vec::new();
    let mut empty_categories: Vec<&'static str> = Vec::new();
    let mut categories_covered = 0usize;
    for cat in Category::ALL {
        let pages: Vec<&Page> = pages_for_category(cat);
        let host_pages = pages.iter().filter(|p| is_host_module(p.module)).count();
        if pages.is_empty() {
            empty_categories.push(cat.label());
        } else {
            categories_covered = categories_covered.saturating_add(1);
        }
        per_category.push(RegistryCategoryCoverage {
            category_label: cat.label(),
            pages: pages.len(),
            host_pages,
        });
    }

    let truncated = override_ids.len() > MAX_REGISTRY_DIGEST_SCAN;
    // Folded identity: `ext.display.Volume` duplicates
    // `ext.display.volume`, it is not a second known override.
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut modules_with: BTreeSet<&str> = BTreeSet::new();
    let mut known = 0usize;
    let mut unknown = 0usize;
    let mut malformed = 0usize;
    let mut duplicate = 0usize;
    let mut scanned = 0usize;
    for id in override_ids.iter().take(MAX_REGISTRY_DIGEST_SCAN) {
        scanned = scanned.saturating_add(1);
        let Some(module) = override_module(id) else {
            malformed = malformed.saturating_add(1);
            continue;
        };
        let folded = fold_identity(id).unwrap_or_else(|| id.clone());
        if !seen_ids.insert(folded) {
            duplicate = duplicate.saturating_add(1);
            continue;
        }
        if page_for_module(module).is_some() {
            known = known.saturating_add(1);
            modules_with.insert(module);
        } else {
            unknown = unknown.saturating_add(1);
        }
    }

    RegistryCoverageDigest {
        total_pages: PAGES.len(),
        host_pages: host_modules.len(),
        stored_only_pages: PAGES.len().saturating_sub(host_modules.len()),
        categories_total: Category::ALL.len(),
        categories_covered,
        empty_categories,
        duplicate_modules,
        per_category,
        host_modules,
        overrides_scanned: scanned,
        overrides_known: known,
        overrides_unknown_module: unknown,
        overrides_malformed: malformed,
        overrides_duplicate: duplicate,
        modules_with_overrides: modules_with.len(),
        truncated,
    }
}

#[cfg(test)]
mod registry_profiles_scope_tests {
    use super::*;

    #[test]
    fn scope_registry_digest_counts_static_registry() {
        let d = plan_registry_coverage_digest(&[]);
        assert_eq!(d.total_pages, PAGES.len());
        assert!(d.total_pages > 0);
        assert_eq!(d.host_pages + d.stored_only_pages, d.total_pages);
        assert_eq!(d.host_modules.len(), d.host_pages);
        assert!(d.host_modules.iter().all(|m| is_host_module(m)));
        assert_eq!(d.categories_total, Category::ALL.len());
        assert_eq!(
            d.categories_covered + d.empty_categories.len(),
            d.categories_total
        );
        assert_eq!(d.per_category.len(), d.categories_total);
        assert_eq!(
            d.per_category.iter().map(|c| c.pages).sum::<usize>(),
            d.total_pages
        );
        assert!(d.registry_sound());
        assert!(d.drift_free());
        assert!(d.summary().contains("page(s)"));
    }

    #[test]
    fn scope_registry_digest_classifies_overrides_without_echo() {
        let first = PAGES[0].module;
        let ids = vec![
            format!("ext.{first}.volume"),
            format!("ext.{first}.volume"),
            "ext.no_such_module_zzz.thing".to_string(),
            "not-an-ext-id".to_string(),
            "ext..missing-module".to_string(),
            "ext.display.".to_string(),
            format!("ext.{first}.has space"),
        ];
        let d = plan_registry_coverage_digest(&ids);
        assert_eq!(d.overrides_scanned, ids.len());
        assert_eq!(d.overrides_known, 1);
        assert_eq!(d.overrides_duplicate, 1);
        assert_eq!(d.overrides_unknown_module, 1);
        assert_eq!(d.overrides_malformed, 4);
        assert_eq!(d.modules_with_overrides, 1);
        assert!(!d.drift_free());
        // Unknown/malformed caller text is never echoed.
        let rendered = format!("{d:?} {}", d.summary());
        assert!(!rendered.contains("no_such_module_zzz"));
        assert!(!rendered.contains("not-an-ext-id"));
    }

    #[test]
    fn scope_registry_digest_flood_and_forged_input_fail_closed() {
        let mut ids: Vec<String> = (0..MAX_REGISTRY_DIGEST_SCAN + 500)
            .map(|i| format!("ext.display.row{i}"))
            .collect();
        ids.push("x".repeat(MAX_REGISTRY_OVERRIDE_ID_BYTES + 1));
        ids.push(format!("ext.display.{}", "y".repeat(10_000)));
        let d = plan_registry_coverage_digest(&ids);
        assert!(d.truncated);
        assert_eq!(d.overrides_scanned, MAX_REGISTRY_DIGEST_SCAN);
        assert!(!d.drift_free());
        // Oversized entries inside the cap are malformed, and
        // their payload never appears in the digest.
        let big = vec!["z".repeat(100_000)];
        let d2 = plan_registry_coverage_digest(&big);
        assert_eq!(d2.overrides_malformed, 1);
        assert_eq!(d2.overrides_known, 0);
        assert!(!format!("{d2:?}").contains("zzzz"));
    }
}

#[cfg(test)]
mod registry_hardening_tests {
    use super::*;

    fn toggle_row(id: &str, on: bool) -> Row {
        Row {
            id: id.into(),
            label: "Probe".into(),
            desc: String::new(),
            kind: RowKind::Toggle { on, locked: false },
        }
    }

    #[test]
    fn identity_refusal_never_sanitizes() {
        assert!(valid_ext_id("ext.accessibility.agent.enabled"));
        assert!(valid_ext_id("ext.display.__header"));
        for bad in [
            "ext.accessibility.agent:enabled",
            "ext.accessibility.agent/enabled",
            "ext.accessibility.agent enabled",
            "ext.accessibility.agent\u{200b}.enabled",
            "ext.accessibility.\u{feff}agent.enabled",
            "ext.accessibility.agent..enabled",
            "ext.accessibility.agent.enabled ",
            " ext.accessibility.agent.enabled",
            "ext.no_such_module.agent.enabled",
            "ext.accessibility.",
            "accessibility.agent.enabled",
        ] {
            assert!(!valid_ext_id(bad), "{bad:?} must refuse");
            assert_eq!(category_for_ext_id(bad), None, "{bad:?}");
            assert_eq!(core_dispatch_target(bad), None, "{bad:?}");
        }
        assert!(!valid_ext_id(&format!("ext.display.{}", "a".repeat(300))));
        // Every rendered registry row carries a valid identity.
        for cat in Category::ALL {
            for row in category_rows(cat) {
                assert!(valid_ext_id(&row.id), "rendered id {:?}", row.id);
            }
        }
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }

    #[test]
    fn deep_link_wrapper_has_no_trim_grant() {
        for padded in [
            " settings://display/display.brightness",
            "settings://display/display.brightness ",
            "\u{a0}settings://display/display.brightness",
            "\u{feff}settings://display/display.brightness",
            "\u{200b}settings://display/display.brightness",
            "settings://display/display.brightness\u{200b}",
            " display.brightness",
            "display.brightness\n",
        ] {
            assert_eq!(parse_deep_link(padded), None, "{padded:?}");
        }
        assert_eq!(
            parse_deep_link("settings://display/display.brightness"),
            Some((Some(Category::Display), "display.brightness".into()))
        );
        // Serializer: benign exact, forged degrades to page only.
        assert_eq!(
            deep_link(Category::Display, "display.brightness"),
            "settings://display/display.brightness"
        );
        assert_eq!(
            deep_link(Category::Startup, "startup.entry:foo.desktop"),
            "settings://startup/startup.entry:foo.desktop"
        );
        for forged in ["a/b", "a?x=1", "a#frag", "a b", "a\u{200b}b", "../etc"] {
            assert_eq!(
                deep_link(Category::Display, forged),
                "settings://display",
                "{forged:?}"
            );
        }
        assert_eq!(
            deep_link(Category::Display, &"a".repeat(5000)),
            "settings://display"
        );
    }

    #[test]
    fn folded_restrictive_values_restrict_permissive_never_grant() {
        for restrictive in ["off", "false", "OFF", "0ff", " off ", "ｏｆｆ", "disabled"] {
            let mut r = toggle_row("ext.accessibility.agent.enabled", true);
            apply_value(&mut r, restrictive, "stored override");
            assert!(
                matches!(r.kind, RowKind::Toggle { on: false, .. }),
                "{restrictive:?} must restrict"
            );
        }
        for permissive in ["ON", "0n", "yes", "enabled", " true "] {
            let mut r = toggle_row("ext.accessibility.agent.enabled", false);
            apply_value(&mut r, permissive, "stored override");
            assert!(
                matches!(r.kind, RowKind::Toggle { on: false, .. }),
                "{permissive:?} must not grant"
            );
        }
        // Choice: folded restrictive selects, folded permissive does not.
        let mut r = Row {
            id: "ext.accessibility.agent.default_permission".into(),
            label: "Permission".into(),
            desc: String::new(),
            kind: RowKind::Choice {
                options: vec!["allow".into(), "ask".into(), "deny".into()],
                selected: 0,
            },
        };
        apply_value(&mut r, "ASK", "stored override");
        assert!(matches!(r.kind, RowKind::Choice { selected: 1, .. }));
        apply_value(&mut r, "ALLOW", "stored override");
        assert!(matches!(r.kind, RowKind::Choice { selected: 1, .. }));
    }

    #[test]
    fn stepper_parse_is_strict_and_unit_matched() {
        assert_eq!(parse_stepper_number("600 ms"), Some(600));
        assert_eq!(parse_stepper_number("110%"), Some(110));
        assert_eq!(parse_stepper_number("-50%"), Some(-50));
        for bad in [
            "50junk", " 50%", "50% ", "50 %", "+50%", "50.5%", "５０%", "50%%",
        ] {
            assert_eq!(parse_stepper_number(bad), None, "{bad:?}");
        }
        let mut r = Row {
            id: "ext.accessibility.vision.text_scale_pct".into(),
            label: "Text scale".into(),
            desc: String::new(),
            kind: RowKind::Stepper {
                label: "100%".into(),
                frac: 0.0,
            },
        };
        apply_value(&mut r, "50 ms", "stored override");
        assert!(matches!(&r.kind, RowKind::Stepper { label, .. } if label == "100%"));
        apply_value(&mut r, "150%", "stored override");
        assert!(matches!(&r.kind, RowKind::Stepper { label, .. } if label == "150%"));
        // Module-qualified audit retention specs do not shadow.
        assert_eq!(
            stepper_spec("ext.time_language.agent.audit.retention_days", "90 days")
                .map(|s| (s.min, s.max)),
            Some((7, 3650))
        );
        assert_eq!(
            stepper_spec("ext.accessibility.agent.audit.retention_days", "90 days")
                .map(|s| (s.min, s.max)),
            Some((1, 365))
        );
    }

    #[test]
    fn folded_and_wrong_typed_overrides_merge_most_restrictive() {
        // Canonical grant + folded restriction, both write orders.
        for folded_first in [true, false] {
            let mut cfg = Config::new();
            let canonical = ("ext.accessibility.agent.enabled", "on");
            let folded = ("ext.accessibility.AGENT.ENABLED", "off");
            let order = if folded_first {
                [folded, canonical]
            } else {
                [canonical, folded]
            };
            for (k, v) in order {
                cfg.set(k, ConfigValue::String(v.into()));
            }
            assert!(!build_accessibility(&cfg).agent.enabled, "{folded_first}");
        }
        // Folded permissive alone never grants.
        let mut cfg = Config::new();
        cfg.set(
            "ext.accessibility.AGENT.ENABLED",
            ConfigValue::String("on".into()),
        );
        assert!(!build_accessibility(&cfg).agent.enabled);
        // Wrong-typed restrictive restricts; wrong-typed grant does not.
        let mut cfg = Config::new();
        cfg.set(
            "ext.accessibility.agent.enabled",
            ConfigValue::String("on".into()),
        );
        cfg.set(
            "ext.accessibility.agent.allow_background_actions",
            ConfigValue::Bool(true),
        );
        let s = build_accessibility(&cfg);
        assert!(s.agent.enabled);
        assert!(!s.agent.allow_background_actions);
        let mut cfg = Config::new();
        cfg.set("ext.accessibility.agent.enabled", ConfigValue::Bool(false));
        assert!(!build_accessibility(&cfg).agent.enabled);
        // Choice duplicate: canonical allow + folded ASK -> Ask.
        let mut cfg = Config::new();
        cfg.set(
            "ext.accessibility.agent.default_permission",
            ConfigValue::String("allow".into()),
        );
        cfg.set(
            "ext.accessibility.AGENT.DEFAULT_PERMISSION",
            ConfigValue::String("ASK".into()),
        );
        assert_eq!(
            build_accessibility(&cfg).agent.default_permission,
            settings_accessibility::Permission::Ask
        );
        // Core wrong-typed restrictive restricts privacy.
        let mut cfg = Config::new();
        cfg.set("privacy.camera", ConfigValue::String("OFF".into()));
        cfg.set("privacy.microphone", ConfigValue::Integer(0));
        let s = build_privacy(&cfg);
        assert!(!s.camera && !s.microphone);
    }

    #[test]
    fn text_overlay_and_replay_duplicates_restrict_both_orders() {
        for overrides in [
            vec![
                ("agent.enabled".into(), "on".into()),
                ("AGENT.ENABLED".into(), "off".into()),
            ],
            vec![
                ("AGENT.ENABLED".into(), "off".into()),
                ("agent.enabled".into(), "on".into()),
            ],
        ] {
            let out = text_overlay("agent.enabled=false", &overrides);
            assert_eq!(out, "agent.enabled=false", "{overrides:?}");
        }
        // Invisible/control value cannot smuggle a second line.
        let out = text_overlay(
            "agent.enabled=false",
            &[("x".into(), "1\u{200b}\nagent.enabled=true".into())],
        );
        assert_eq!(out, "agent.enabled=false");
        // Replay: duplicate toggles merge, never flip back.
        let rows = vec![toggle_row("wifi", true)];
        for overrides in [
            vec![("wifi".into(), "on".into()), ("wifi".into(), "off".into())],
            vec![("wifi".into(), "off".into()), ("wifi".into(), "on".into())],
        ] {
            let mut applied = Vec::new();
            replay_overrides(&rows, &overrides, |id, a| applied.push((id.to_string(), a)));
            assert_eq!(applied, vec![("wifi".to_string(), Action::Toggle)]);
        }
        // Replay stepper: out-of-range refused, not clamped.
        let rows = vec![Row {
            id: "snap.gap_px".into(),
            label: "Gap".into(),
            desc: String::new(),
            kind: RowKind::Stepper {
                label: "8 px".into(),
                frac: 0.0,
            },
        }];
        let mut applied = Vec::new();
        replay_overrides(
            &rows,
            &[("snap.gap_px".into(), "99999 px".into())],
            |id, a| applied.push((id.to_string(), a)),
        );
        assert!(applied.is_empty());
    }

    #[test]
    fn floods_and_echoes_are_bounded_and_redacted() {
        // Search: flood row and flood query refused, benign exact.
        let flood = vec![(
            Category::Display,
            Row {
                id: "ext.display.x".into(),
                label: "magnifier".repeat(5000),
                desc: String::new(),
                kind: RowKind::Info("x".into()),
            },
        )];
        assert!(search("magnifier", &flood).is_empty());
        assert!(search(&"x ".repeat(200_000), &flood).is_empty());
        // Render: credential-shaped material redacts generatively.
        for secret in [
            "password=hunter2zz",
            "p4ssw0rd=hunter2zz",
            "pass\u{200b}word=hunter2zz",
            "ｐａｓｓｗｏｒｄ＝hunter2zz",
            "Bearer hunter2zz",
            "https://user:hunter2zz@example.com/",
        ] {
            let rendered = render_bounded(secret);
            assert!(
                !rendered.contains("hunter2zz"),
                "{secret:?} -> {rendered:?}"
            );
        }
        assert_eq!(render_bounded("Magnifier"), "Magnifier");
        assert!(render_bounded(&"a".repeat(5000)).chars().count() <= 129);
        // Flatten: invalid prefix and aggregate cap.
        let mut cfg = Config::new();
        for i in 0..40_000 {
            cfg.set(
                &format!("ext.display.k{i}"),
                ConfigValue::String("v".into()),
            );
        }
        assert!(flatten_config_strings(&cfg, "ext.display").len() <= 32_768);
        assert!(flatten_config_strings(&cfg, "ext.display\u{200b}").is_empty());
        // Digest: folded duplicate + malformed native counted.
        let d = plan_registry_coverage_digest(&[
            "ext.display.volume".into(),
            "ext.display.Volume".into(),
            "ext.display.vol\u{200b}ume".into(),
            "ext.display.a/b".into(),
        ]);
        assert_eq!(d.overrides_known, 1);
        assert_eq!(d.overrides_duplicate, 1);
        assert_eq!(d.overrides_malformed, 2);
    }

    #[test]
    fn apply_write_and_clear_refuse_forged_identity() {
        let forged = toggle_row("ext.accessibility.agent:enabled", false);
        assert!(apply_write(&forged, Action::Toggle, None).is_err());
        let unknown = toggle_row("ext.no_such_module.agent.enabled", false);
        assert!(apply_write(&unknown, Action::Toggle, None).is_err());
        assert!(clear_override("ext.accessibility.agent:enabled").is_err());
        assert!(clear_override("privacy.camera").is_err());
        let mut cfg = Config::new();
        assert!(
            apply_journal_restore(&mut cfg, "ext.accessibility.AGENT.ENABLED", Some("on")).is_err()
        );
        assert!(
            apply_journal_restore(&mut cfg, "ext.accessibility.agent.enabled", Some("on")).is_ok()
        );
    }
}
