//! Crabby Archive — standalone archive manager on the Crabby UI
//! engine (own platform/render/text/theme crates, no frameworks).
//!
//! Open/list/extract/test ZIP, TAR, TAR.GZ, gzip/xz/bzip2/zstd, 7z
//! and RAR5/RAR4 (stored + compressed; RAR5 AES-256 / RAR4
//! AES-128 encrypted stored/compressed decrypts with a
//! password) via
//! crabby-core; create
//! ZIP/TAR/TAR.GZ/7Z from
//! a drag-and-drop queue (the Format button cycles all four).
//! Password-protected entries are detected and flagged; ZIP
//! password decryption (traditional ZipCrypto and WinZip AES),
//! 7z AES-256, RAR5 AES-256 and RAR4 AES-128 decryption
//! (stored/compressed entries and encrypted headers) are
//! supported in
//! the model, and
//! this window prompts for the password (masked input, wrong-
//! password retry, cancel) when opening a header-encrypted
//! archive or previewing / extracting / testing encrypted
//! entries. The password is used for that one operation only:
//! never retained, logged, or persisted, so the next encrypted
//! operation prompts again. ZIP strong encryption is
//! refused with the reason and never prompts
//! or fakes success.
//!
//! Usage: crabby-archive [--theme light|dark|glass] [--locale en|fr|de|es] [ARCHIVE]
//! Drop an archive on the window to open it; drop other files to
//! queue them for a new archive. Filter box + Sort cycle the
//! listing, Preview shows a bounded text/hex preview of the
//! selected entry, the overwrite mode (skip/replace/fail) is
//! explicit, Ctrl+click multi-selects, queue rows have a remove
//! control. Keys: E extract all, T test, I inspect, P preview, C convert, D edit
//! (rename/delete selected, add queued files; writes a new
//! verified archive, original never overwritten),
//! arrows move selection, Ctrl+F focuses the filter.
//! Keyboard / assistive tech (issue #9): Tab and Shift+Tab move
//! through every control (command bar, create-queue remove
//! controls, filter/sort/preview/overwrite, then the visible
//! entry rows as a roving group) with a visible focus ring;
//! arrows/Home/End/PageUp/PageDown move within groups and
//! selection follows focus in the entry list; Alt+E/T/I/P/F
//! mnemonics focus Extract All/Test/Inspect/Preview/Filter;
//! Enter or Space activates the focused control. Controls
//! register accessible names/roles/states via `push_semantic`,
//! so the same registry serves pointer, keyboard and the
//! semantics tree published to the AT-SPI bridge on Unix.
//! Dialogs (inspect/preview/password) are modal in the
//! registry: only their own controls are reachable while open,
//! focus lands inside on open and returns on close. The
//! password field's accessible name carries only a character
//! count — the password itself never reaches the tree, a
//! status string, or a log. Not yet verified with a real
//! screen reader (Orca/Accerciser pass still owed).
//!
//! QA hooks: CRABBY_ARCHIVE_RENDER=/path/out.ppm renders headless
//! and exits (a `.png` path writes PNG instead, e.g.
//! archive-<theme>-<size>-<state>.png);
//! CRABBY_ARCHIVE_RENDER_SIZE=<w>x<h> sets the logical render
//! window (strict parse, 640-5120 x 480-2880; default
//! 1280x800); CRABBY_ARCHIVE_RENDER_STATE=a11y-focus renders the
//! keyboard-focus state for screenshots; CRABBY_ARCHIVE_DEMO=1
//! loads the labeled sample,
//! queues two sample files, and runs the integrity test;
//! CRABBY_ARCHIVE_DIALOG=preview|inspect|convert|edit|password|password-error|none
//! (password states preview the first entry, prompting if it is
//! encrypted; a dummy masked value / rejected attempt is shown
//! for screenshot QA only), CRABBY_ARCHIVE_FILTER=text,
//! CRABBY_ARCHIVE_SORT=name|size|modified,
//! CRABBY_ARCHIVE_FORMAT=zip|tar|tar.gz|7z preselects the create format,
//! CRABBY_ARCHIVE_RENDER_STATE=filtered|multi-select|no-matches|convert|
//! queue-problems|empty-archive|drag-over drives the sample
//! into those listing/queue/drop states for screenshot QA.
//! CRABBY_ARCHIVE_ACCENT=coral|teal|navy|#rrggbb (QA override;
//! else the shared accent loader), CRABBY_UI_SCALE=<pct>
//! (shared suite density override) also
//! scales the headless framebuffer: 125% renders 1600x1000 and
//! 150% renders 1920x1200 physical pixels for the same
//! 1280x800 logical window (issue #11 display-scale QA); with
//! CRABBY_ARCHIVE_RENDER_SIZE the same scaling applies to
//! that logical size.

use std::path::PathBuf;
use std::time::{Duration, Instant};

mod chrome;
mod command_bar;
mod content;
mod dialogs;
mod i18n;
mod sidebar;
mod theme;

// Region modules reach these through `super::*`.
#[allow(unused_imports)]
use chrome::{draw_file, draw_folder, pill_button, status_pill_rect};
#[allow(unused_imports)]
use command_bar::{buttons, command_group_rects, theme_seg_rect, theme_segments, Btn};
use content::{listing_controls, table_rect};
use crabby_archive::analysis::preflight_create;
use crabby_archive::password_prompt::{
    password_required, scrub_password, wrong_password, PasswordPrompt,
};
use crabby_archive::{
    analyze_listing, converted_name, edit_spec_for, edited_name, format_size, load_archive_prefs,
    looks_like_archive, sample_archive, sample_deb_archive, sample_split_archive,
    sample_zip64_archive, save_archive_prefs, ArchiveDoc, ArchivePrefs, ConvertPlan, CreateFormat,
    CreateSpec, DropQueue, EditOp, EntryPreview, EntryStatus, EntryView, Overwrite, QueueState,
    Result as ArchiveResult, SortKey,
};
use crabby_suite_ui::chrome as suite;
use crabby_suite_ui::chrome::{parse_render_size, DamagePresenter, PresentDecision};
use crabby_suite_ui::{
    A11yKey, A11yKeyOutcome, AccentChoice, HitMeta, Hits, HoverFades, SuiteA11y, Text,
};
#[allow(unused_imports)]
use dialogs::{
    convert_rects, dialog_close_rect, draw_dialog_close, edit_rects, inspect_rect, preview_rect,
    prompt_rects,
};
use foundation::{Color, Point, Rect};
use i18n::{tr, Locale};
use platform::{create_window, Event, Key, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use sidebar::{queue_first_baseline, sidebar_rect};
use theme::ArchiveDesign;
use ui::{Theme, ThemeKind};

/// Draw context for one frame: design tokens (theme.rs,
/// derived from the shared palette + the user's accent
/// family) and the shared suite palette for suite helpers,
/// computed once per frame and shared by every region.
pub(crate) struct DrawCtx {
    pub design: ArchiveDesign,
    pub pal: crabby_suite_ui::chrome::Pal,
    pub w: f32,
    pub h: f32,
    pub high_contrast: bool,
}

impl DrawCtx {
    fn accent_mark(&self) -> Color {
        if self.high_contrast {
            self.pal.accent
        } else {
            self.design.accent_mark
        }
    }
    fn teal_mark(&self) -> Color {
        if self.high_contrast {
            self.pal.info
        } else {
            self.design.teal
        }
    }
}

/// WCAG contrast ratio between two opaque colors.
#[cfg(test)]
fn contrast_ratio(a: Color, b: Color) -> f32 {
    let (la, lb) = (a.relative_luminance(), b.relative_luminance());
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Density-scaled (was const 52.0 at 100%).
fn title_h() -> f32 {
    52.0 / 56.0 * crabby_suite_ui::density_metrics().title_h
}
/// Density-scaled (was const 48.0 at 100%).
fn cmd_h() -> f32 {
    48.0 * crabby_suite_ui::current_density()
        .ui()
        .max(crabby_suite_ui::current_density().text())
}
/// Density-scaled (was const 30.0 at 100%).
fn status_h() -> f32 {
    30.0 / 32.0 * crabby_suite_ui::density_metrics().status_h
}
/// Effective layout scale: UI scale and text scale compose in
/// `text()`, so spacing derived from it tracks both sliders.
fn scale_s() -> f32 {
    crabby_suite_ui::current_density()
        .text()
        .max(crabby_suite_ui::current_density().ui())
}
/// Sidebar width grows sub-linearly with scale: enough for the
/// larger info labels without starving the listing table.
fn side_width_for(s: f32) -> f32 {
    (272.0 * s.max(0.5).sqrt()).min(360.0)
}
fn side_w() -> f32 {
    side_width_for(scale_s())
}
/// Headless render geometry for a UI-scale percent: logical
/// window stays 1280x800, framebuffer (physical px) and the
/// painter scale grow with the percent, mirroring a HiDPI
/// window at that display scale. 100% is the historical size.
fn render_dimensions(ui_scale_pct: u16) -> (u32, u32, f32) {
    render_dimensions_for((1280, 800), ui_scale_pct)
}

/// Physical framebuffer for a logical render window at a
/// UI-scale percent (see `render_dimensions`).
fn render_dimensions_for(logical: (u32, u32), ui_scale_pct: u16) -> (u32, u32, f32) {
    let scale = ui_scale_pct as f32 / 100.0;
    (
        (logical.0 as f32 * scale).round() as u32,
        (logical.1 as f32 * scale).round() as u32,
        scale,
    )
}
/// Density-scaled (was const 34.0 at 100%).
fn row_h() -> f32 {
    34.0 / 40.0 * crabby_suite_ui::density_metrics().row_h
}

// Text rendering uses the shared `crabby_suite_ui::Text`
// (imported above): load/width/fit/draw signatures match the
// former local copy, and right-aligned labels go through its
// `draw_right` with `bold = false`, same geometry/baselines.

// ---------- app ----------
/// Operation waiting on the password prompt. Carries everything
/// needed to retry after a wrong password and to report a
/// cancel honestly; never carries the password itself.
#[derive(Clone)]
enum Pending {
    Open(PathBuf),
    Preview {
        index: usize,
        name: String,
    },
    Extract {
        indices: Vec<usize>,
        label: String,
    },
    Test,
    Convert {
        indices: Option<Vec<usize>>,
        label: String,
    },
    Edit {
        ops: Vec<EditOp>,
        label: String,
        clear_queue: bool,
    },
}

struct App {
    theme: Theme,
    locale: Locale,
    doc: ArchiveDoc,
    is_sample: bool,
    /// Selected entry indices (into `doc.entries`); Ctrl+click
    /// toggles membership for multi-extract.
    selected: Vec<usize>,
    scroll: usize,
    hover: Point,
    drag_over: bool,
    queue: DropQueue,
    spec: CreateSpec,
    prefs: ArchivePrefs,
    status: String,
    inspect: bool,
    /// Modal convert/repack dialog open; scope toggle inside it.
    convert_dialog: bool,
    convert_selected_only: bool,
    /// Modal edit dialog open; rename field text inside it.
    edit_dialog: bool,
    edit_rename: String,
    filter: String,
    filter_focused: bool,
    sort: SortKey,
    overwrite: Overwrite,
    preview: Option<(String, Vec<String>)>,
    /// Modal password prompt, when an encrypted operation is
    /// waiting on one. While set, it owns keyboard/clicks.
    prompt: Option<PasswordPrompt<Pending>>,
    /// Semantic hit registry rebuilt each frame in Tab order:
    /// the single source for pointer, keyboard and AT.
    hits: Hits,
    /// Keyboard focus / semantics / high-contrast wiring over
    /// the shared hit registry (see `crabby_suite_ui::a11y`).
    a11y: SuiteA11y,
    /// Bridge rendezvous: published tree snapshot + AT command
    /// queue (AT-SPI on Unix; see issue #9).
    a11y_shared: ui::A11yShared,
    /// Focus to restore when a modal dialog closes, and focus
    /// to apply after the next draw registers its control
    /// (scroll-follow into rows not yet in the registry).
    return_focus: Option<String>,
    pending_focus: Option<String>,
    /// User's accent family (shared loader; theme.rs).
    accent: AccentChoice,
    /// Shared hover-fade state for pill/row hovers.
    hover_fades: HoverFades,
}

impl App {
    fn new(theme: Theme) -> Self {
        let a11y = SuiteA11y::load();
        let reduced_motion = a11y.reduced_motion();
        // Accessibility settings (high contrast, reduced
        // transparency) resolve through SuiteA11y, not beside it.
        let theme = a11y.theme(theme.kind);
        // Persisted prefs (format/level/sort/overwrite/recent);
        // demo/screenshot runs stay deterministic on defaults.
        // Tests are hermetic: never load (or later save) the
        // developer's real prefs — parallel GUI tests cycling
        // sort/overwrite otherwise race on the shared file.
        let prefs = if cfg!(test)
            || std::env::var_os("CRABBY_ARCHIVE_DEMO").is_some()
            || std::env::var_os("CRABBY_ARCHIVE_RENDER").is_some()
        {
            ArchivePrefs::default()
        } else {
            load_archive_prefs()
        };
        let (spec, sort, overwrite) = (prefs.spec, prefs.sort, prefs.overwrite);
        Self {
            theme,
            locale: Locale::from_env(),
            doc: sample_archive(),
            is_sample: true,
            selected: vec![1],
            scroll: 0,
            hover: Point::new(-100.0, -100.0),
            drag_over: false,
            queue: DropQueue::new(),
            spec,
            prefs,
            status: tr(Locale::from_env(), "sample_status").into(),
            inspect: false,
            convert_dialog: false,
            convert_selected_only: false,
            edit_dialog: false,
            edit_rename: String::new(),
            filter: String::new(),
            filter_focused: false,
            sort,
            overwrite,
            preview: None,
            prompt: None,
            hits: Hits::default(),
            a11y,
            a11y_shared: ui::A11yShared::new(),
            return_focus: None,
            pending_focus: None,
            accent: theme::load_accent(),
            hover_fades: HoverFades::new(reduced_motion),
        }
    }
    fn persist_prefs(&mut self) {
        self.prefs.spec = self.spec;
        self.prefs.sort = self.sort;
        self.prefs.overwrite = self.overwrite;
        if !cfg!(test)
            && std::env::var_os("CRABBY_ARCHIVE_DEMO").is_none()
            && std::env::var_os("CRABBY_ARCHIVE_RENDER").is_none()
        {
            save_archive_prefs(&self.prefs);
        }
    }
    fn design(&self) -> ArchiveDesign {
        let settings = self.a11y.settings();
        ArchiveDesign::derive(
            self.theme.kind,
            self.accent,
            settings.reduced_transparency == ui::Preference::On,
            settings.reduced_motion == ui::Preference::On,
        )
    }
    fn high_contrast(&self) -> bool {
        matches!(self.a11y.settings().contrast, ui::ContrastMode::Theme(_))
    }
    fn open(&mut self, path: PathBuf) {
        match self.try_open(&path, None) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                // Header-encrypted archive (7z): even the
                // listing needs the password.
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.display().to_string());
                self.show_prompt(
                    Pending::Open(path),
                    format!(
                        "{name} is encrypted, including its file listing. Enter its password to open it."
                    ),
                );
            }
            Err(e) => self.status = format!("Could not open {}: {e}", path.display()),
        }
    }
    fn try_open(&mut self, path: &PathBuf, password: Option<&[u8]>) -> ArchiveResult<()> {
        let doc = ArchiveDoc::open_path_with_password(path, password)?;
        self.status = format!("Opened {} — {}", doc.display_name, doc.listing_summary());
        self.doc = doc;
        self.is_sample = false;
        self.prefs.note_opened(path);
        self.persist_prefs();
        self.selected.clear();
        self.scroll = 0;
        self.preview = None;
        Ok(())
    }

    /// Show the modal password prompt for `pending`. The
    /// password is used for that one operation only and is
    /// never retained, logged, or persisted.
    fn show_prompt(&mut self, pending: Pending, detail: String) {
        if self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        self.inspect = false;
        self.preview = None;
        self.filter_focused = false;
        self.prompt = Some(PasswordPrompt::new(pending, "Password required", detail));
        self.status =
            "Password required. It is used once and never stored. Enter to unlock, Esc to cancel."
                .into();
    }

    /// Enter / Unlock button: run the pending operation with
    /// the typed password exactly once, scrub our copy, then
    /// close on success, keep the prompt (error state, empty
    /// field) on a wrong password, or close and report any
    /// other failure honestly.
    fn submit_prompt(&mut self) {
        let Some(prompt) = &mut self.prompt else {
            return;
        };
        let pending = prompt.action().clone();
        let mut password = prompt.take_password();
        let result: ArchiveResult<()> = match &pending {
            Pending::Open(path) => self.try_open(path, Some(&password)),
            Pending::Preview { index, .. } => self.try_preview(*index, Some(&password)),
            Pending::Extract { indices, .. } => self.try_extract(indices, Some(&password)),
            Pending::Convert { indices, .. } => {
                self.try_convert(indices.as_deref(), Some(&password))
            }
            Pending::Edit {
                ops, clear_queue, ..
            } => self.try_edit(ops, Some(&password), *clear_queue),
            Pending::Test => {
                let report = self.doc.test_integrity_with_password(Some(&password));
                let wrong = report.results.iter().any(
                    |(_, st)| matches!(st, EntryStatus::Failed(m) if m.contains("wrong password")),
                );
                if wrong {
                    // Synthesized so the shared reject path
                    // below handles it like the other actions.
                    Err(crabby_archive::password_prompt::wrong_password_error())
                } else {
                    self.status = report.summary();
                    Ok(())
                }
            }
        };
        scrub_password(&mut password);
        match result {
            Ok(()) => self.prompt = None,
            Err(e) if wrong_password(&e) => {
                if let Some(prompt) = &mut self.prompt {
                    let attempts = prompt.reject(format!(
                        "That password was rejected ({e}). Check it and try again, or Cancel."
                    ));
                    self.status = format!(
                        "Password rejected (attempt {attempts}). Nothing was decrypted; prompt kept open for retry."
                    );
                }
            }
            Err(e) => {
                self.prompt = None;
                self.status = match &pending {
                    Pending::Open(path) => {
                        format!("Could not open {}: {e}", path.display())
                    }
                    Pending::Preview { name, .. } => {
                        format!("Preview unavailable for {name}: {e}")
                    }
                    Pending::Extract { .. } => format!("Extract failed: {e}"),
                    Pending::Convert { .. } => format!("Convert failed: {e}"),
                    Pending::Edit { .. } => format!("Edit failed: {e}"),
                    Pending::Test => format!("Test failed: {e}"),
                };
            }
        }
    }

    /// Esc / Cancel button: discard the typed password and
    /// say plainly what did not happen.
    fn cancel_prompt(&mut self) {
        let Some(prompt) = self.prompt.take() else {
            return;
        };
        self.status = match prompt.cancel() {
            Pending::Open(path) => format!(
                "Open cancelled — {} was not opened; current archive unchanged.",
                path.display()
            ),
            Pending::Preview { name, .. } => {
                format!("Preview cancelled — {name} was not decrypted.")
            }
            Pending::Extract { label, .. } => {
                format!("Extract cancelled — {label} was not extracted; nothing written.")
            }
            Pending::Convert { label, .. } => {
                format!("Convert cancelled — {label} was not converted; nothing written.")
            }
            Pending::Edit { label, .. } => {
                format!("Edit cancelled — {label} was not edited; nothing written.")
            }
            Pending::Test => "Test cancelled — password-protected entries were not tested.".into(),
        };
    }
    fn extract_dest(&self) -> PathBuf {
        let base = self
            .doc
            .path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let stem = self
            .doc
            .display_name
            .trim_end_matches(" (sample)")
            .rsplit('.')
            .last()
            .unwrap_or("archive")
            .to_string();
        let stem = if stem.is_empty() || stem == self.doc.display_name {
            "archive".to_string()
        } else {
            self.doc
                .display_name
                .trim_end_matches(" (sample)")
                .strip_suffix(&format!(".{stem}"))
                .unwrap_or("archive")
                .to_string()
        };
        // The display name is archive-controlled at the API
        // level: the destination folder name must be one
        // sanitized component, never a path the name smuggles
        // in (`../../x.zip` extracting beside the archive is
        // the caller's choice; escaping it is not).
        let stem: String = stem
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("archive")
            .chars()
            .map(|c| {
                if c.is_control() || crabby_archive::is_invisible_format(c) {
                    '-'
                } else {
                    c
                }
            })
            .take(200)
            .collect();
        let stem = stem.trim_end_matches(['.', ' ']);
        let stem = if stem.is_empty() || stem == "." || stem == ".." {
            "archive"
        } else {
            stem
        };
        base.join(format!("{stem}-extracted"))
    }
    fn extract(&mut self, only_selected: bool) {
        let indices: Vec<usize> = if only_selected {
            if self.selected.is_empty() {
                self.status = "Select an entry first, or use Extract All.".into();
                return;
            }
            self.selected.clone()
        } else {
            (0..self.doc.entries.len()).collect()
        };
        match self.try_extract(&indices, None) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                let encrypted = indices
                    .iter()
                    .filter(|&&i| self.doc.entries[i].encryption.is_encrypted())
                    .count();
                let label = if indices.len() == 1 {
                    self.doc.entries[indices[0]].name.clone()
                } else {
                    format!("{} entries", indices.len())
                };
                let detail = format!(
                    "{label} in {} {} password-protected ({encrypted} encrypted). Enter the archive password to extract.",
                    self.doc.display_name,
                    if indices.len() == 1 { "is" } else { "include" }
                );
                self.show_prompt(Pending::Extract { indices, label }, detail);
            }
            Err(e) => self.status = format!("Extract failed: {e}"),
        }
    }
    fn try_extract(&mut self, indices: &[usize], password: Option<&[u8]>) -> ArchiveResult<()> {
        let dest = self.extract_dest();
        let r = self
            .doc
            .extract_with_password(indices, &dest, self.overwrite, password)?;
        self.status = format!(
            "Extracted {} file{} ({}) to {}{}{}",
            r.written.len(),
            if r.written.len() == 1 { "" } else { "s" },
            format_size(r.bytes_written),
            dest.display(),
            if r.skipped.is_empty() {
                String::new()
            } else {
                format!(" — {} already existed, skipped", r.skipped.len())
            },
            // Inexact modification-time stamps are named, never
            // silently claimed as restored.
            r.mtime_warning_summary()
                .map(|w| format!(" — {w}"))
                .unwrap_or_default()
        );
        Ok(())
    }
    fn test(&mut self) {
        // Encrypted entries the model can decrypt get a prompt
        // so they are verified, not skipped. Undecryptable
        // encryption (ZIP strong) never prompts.
        if self.doc.has_decryptable_encrypted() {
            let detail = format!(
                "{} password-protected {} in {} will be decrypted and verified. Enter the archive password to test them.",
                self.doc.encrypted_count(),
                if self.doc.encrypted_count() == 1 {
                    "entry"
                } else {
                    "entries"
                },
                self.doc.display_name
            );
            self.show_prompt(Pending::Test, detail);
        } else {
            self.status = self.doc.test_integrity().summary();
        }
    }
    fn create(&mut self) {
        if self.queue.ready_count() == 0 {
            self.status = "Queue is empty — drop files on the window first.".into();
            return;
        }
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut out = cwd.join(format!("crabby-archive.{}", self.spec.format.extension()));
        let mut n = 1;
        while out.exists() {
            out = cwd.join(format!(
                "crabby-archive-{n}.{}",
                self.spec.format.extension()
            ));
            n += 1;
        }
        match self.queue.create_file(self.spec, &out) {
            Ok((bytes, warnings)) => {
                self.status = format!(
                    "Created {} ({}, {}){}",
                    out.display(),
                    self.spec.format.label(),
                    format_size(bytes),
                    if warnings.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", warnings.join("; "))
                    }
                );
                // Keep non-ready items queued (the status
                // warnings name them as not included);
                // clearing the whole queue discarded them.
                self.queue.clear_ready();
                self.open(out);
            }
            Err(e) => self.status = format!("Create failed: {e}"),
        }
    }
    /// Indices the convert dialog would carry over right now.
    fn convert_indices(&self) -> Option<Vec<usize>> {
        if self.convert_selected_only {
            Some(self.selected.clone())
        } else {
            None
        }
    }
    fn convert_plan(&self) -> ConvertPlan {
        self.doc.convert_plan(self.convert_indices().as_deref())
    }
    /// Collision-free output path beside the source archive
    /// (or the working directory for the sample): the writer
    /// itself never overwrites, this only picks a free name.
    fn convert_out_path(&self) -> PathBuf {
        let base = self
            .doc
            .path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let name = converted_name(&self.doc.display_name, self.spec);
        let ext = self.spec.format.extension();
        let stem = name
            .strip_suffix(&format!(".{ext}"))
            .unwrap_or(&name)
            .to_string();
        let mut out = base.join(&name);
        let mut n = 1;
        while out.exists() {
            out = base.join(format!("{stem}-{n}.{ext}"));
            n += 1;
        }
        out
    }
    fn open_convert(&mut self) {
        if self.doc.entries.is_empty() {
            self.status = "Nothing to convert — this archive has no entries.".into();
            return;
        }
        if self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        self.inspect = false;
        self.preview = None;
        self.convert_dialog = true;
        self.status =
            "Convert: pick scope and format. The new archive is verified by reopening; the original is never overwritten. Esc closes."
                .into();
    }
    /// Dialog Convert button: run, prompting for the password
    /// first when decryptable encrypted entries are in scope.
    /// The dialog's warning line states the output will not be
    /// encrypted before the user commits.
    fn run_convert(&mut self) {
        let indices = self.convert_indices();
        match self.try_convert(indices.as_deref(), None) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                let plan = self.convert_plan();
                let label = format!(
                    "{} entr{}",
                    plan.indices.len(),
                    if plan.indices.len() == 1 { "y" } else { "ies" }
                );
                let detail = format!(
                    "{label} in {} include {} password-protected. Enter the archive password to convert. The new {} archive will NOT be password-protected.",
                    self.doc.display_name,
                    plan.encrypted,
                    self.spec.format.label()
                );
                self.convert_dialog = false;
                self.show_prompt(Pending::Convert { indices, label }, detail);
            }
            Err(e) => self.status = format!("Convert failed: {e}"),
        }
    }
    fn try_convert(
        &mut self,
        indices: Option<&[usize]>,
        password: Option<&[u8]>,
    ) -> ArchiveResult<()> {
        let out = self.convert_out_path();
        let report = self
            .doc
            .convert_to_file(indices, self.spec, &out, password)?;
        self.convert_dialog = false;
        self.status = format!("{}: {}", out.display(), report.summary(self.spec.format));
        Ok(())
    }
    /// Writable spec for an edit: keep the archive's format
    /// where a writer exists (read-only containers edit into
    /// ZIP, stated in the dialog), at the current level tier.
    fn edit_spec(&self) -> CreateSpec {
        let mut spec = edit_spec_for(self.doc.format, self.spec.level);
        if spec.format == CreateFormat::TarGz && !spec.level.compresses() {
            spec.level = crabby_archive::CompressionLevel::Normal;
        }
        spec
    }
    fn edit_out_path(&self) -> PathBuf {
        let base = self
            .doc
            .path
            .as_ref()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let spec = self.edit_spec();
        let name = edited_name(&self.doc.display_name, spec);
        let ext = spec.format.extension();
        let stem = name
            .strip_suffix(&format!(".{ext}"))
            .unwrap_or(&name)
            .to_string();
        let mut out = base.join(&name);
        let mut n = 1;
        while out.exists() {
            out = base.join(format!("{stem}-{n}.{ext}"));
            n += 1;
        }
        out
    }
    fn open_edit(&mut self) {
        if self.doc.entries.is_empty() {
            self.status = "Nothing to edit — this archive has no entries.".into();
            return;
        }
        if self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        self.inspect = false;
        self.preview = None;
        self.convert_dialog = false;
        self.edit_dialog = true;
        self.edit_rename = self
            .selected
            .first()
            .and_then(|i| self.doc.entries.get(*i))
            .map(|e| e.name.trim_end_matches('/').to_string())
            .unwrap_or_default();
        self.status =
            "Edit: rename or delete the selected entries, or add the queued files. Writes a new verified archive; the original is never overwritten. Esc closes."
                .into();
    }
    /// Run one edit action from the dialog, prompting for the
    /// password first when kept encrypted entries need it
    /// (the dialog warns the output will not be encrypted).
    fn run_edit(&mut self, ops: Vec<EditOp>, label: String, clear_queue: bool) {
        match self.try_edit(&ops, None, clear_queue) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                let plan = self.doc.edit_plan(&ops);
                let detail = format!(
                    "{} in {} include {} password-protected. Enter the archive password to edit. The new {} archive will NOT be password-protected.",
                    label,
                    self.doc.display_name,
                    plan.encrypted,
                    self.edit_spec().format.label()
                );
                self.edit_dialog = false;
                self.show_prompt(
                    Pending::Edit {
                        ops,
                        label,
                        clear_queue,
                    },
                    detail,
                );
            }
            Err(e) => self.status = format!("Edit failed: {e}"),
        }
    }
    fn try_edit(
        &mut self,
        ops: &[EditOp],
        password: Option<&[u8]>,
        clear_queue: bool,
    ) -> ArchiveResult<()> {
        let spec = self.edit_spec();
        let out = self.edit_out_path();
        let report = self.doc.edit_to_file(ops, spec, &out, password)?;
        self.edit_dialog = false;
        if clear_queue {
            self.queue.clear_ready();
        }
        self.status = format!("{}: {}", out.display(), report.summary(spec.format));
        Ok(())
    }
    fn edit_rename_selected(&mut self) {
        let Some(&index) = self.selected.first() else {
            self.status = "Select an entry to rename first.".into();
            return;
        };
        let new_name = self.edit_rename.trim().to_string();
        if new_name.is_empty() {
            self.status = "Rename: type the new entry name first.".into();
            return;
        }
        let label = format!(
            "rename of {}",
            self.doc
                .entries
                .get(index)
                .map(|e| e.name.as_str())
                .unwrap_or("entry")
        );
        self.run_edit(vec![EditOp::Rename { index, new_name }], label, false);
    }
    fn edit_delete_selected(&mut self) {
        if self.selected.is_empty() {
            self.status = "Select entries to delete first.".into();
            return;
        }
        let ops: Vec<EditOp> = self
            .selected
            .iter()
            .map(|&index| EditOp::Delete { index })
            .collect();
        let label = format!(
            "deletion of {} selected entr{}",
            ops.len(),
            if ops.len() == 1 { "y" } else { "ies" }
        );
        self.run_edit(ops, label, false);
    }
    fn edit_add_queued(&mut self) {
        if self.queue.ready_count() == 0 {
            self.status =
                "Queue is empty: drop files onto the window first, then add them here.".into();
            return;
        }
        match self.queue.expand() {
            Ok((items, warnings)) => {
                let count = items.len();
                let ops: Vec<EditOp> = items.into_iter().map(EditOp::Add).collect();
                let label = format!(
                    "addition of {count} queued entr{}",
                    if count == 1 { "y" } else { "ies" }
                );
                if !warnings.is_empty() {
                    self.status = warnings.join("; ");
                }
                self.run_edit(ops, label, true);
            }
            Err(e) => self.status = format!("Edit failed: {e}"),
        }
    }
    fn drop_files(&mut self, paths: Vec<PathBuf>) {
        self.drag_over = false;
        if paths.len() == 1 && looks_like_archive(&paths[0]) {
            self.open(paths.into_iter().next().unwrap());
            return;
        }
        let added = self.queue.add_paths(&paths);
        self.status = format!(
            "Queued {added} item{} for a new {} archive ({} ready). Pick format/level, then Create.",
            if added == 1 { "" } else { "s" },
            self.spec.format.label(),
            self.queue.ready_count()
        );
    }
    fn visible(&self) -> Vec<EntryView> {
        self.doc.visible_entries(&self.filter, self.sort)
    }

    fn sort_label(&self) -> &'static str {
        match self.sort {
            SortKey::ArchiveOrder => tr(self.locale, "sort_archive_order"),
            SortKey::Name => tr(self.locale, "sort_name"),
            SortKey::SizeDesc => tr(self.locale, "sort_largest"),
            SortKey::SizeAsc => tr(self.locale, "sort_smallest"),
            SortKey::ModifiedDesc => tr(self.locale, "sort_newest"),
        }
    }

    fn cycle_sort(&mut self) {
        self.sort = match self.sort {
            SortKey::ArchiveOrder => SortKey::Name,
            SortKey::Name => SortKey::SizeDesc,
            SortKey::SizeDesc => SortKey::SizeAsc,
            SortKey::SizeAsc => SortKey::ModifiedDesc,
            SortKey::ModifiedDesc => SortKey::ArchiveOrder,
        };
        self.scroll = 0;
        self.status = format!("Sorted by {}.", self.sort_label());
        self.persist_prefs();
    }

    fn overwrite_label(&self) -> &'static str {
        match self.overwrite {
            Overwrite::Skip => tr(self.locale, "overwrite_skip"),
            Overwrite::Replace => tr(self.locale, "overwrite_replace"),
            Overwrite::Fail => tr(self.locale, "overwrite_fail"),
        }
    }

    fn cycle_overwrite(&mut self) {
        self.overwrite = match self.overwrite {
            Overwrite::Skip => Overwrite::Replace,
            Overwrite::Replace => Overwrite::Fail,
            Overwrite::Fail => Overwrite::Skip,
        };
        self.status = format!("Extract will: {}.", self.overwrite_label());
        self.persist_prefs();
    }

    /// Bounded preview of the (first) selected entry. Text is
    /// line-wrapped by the dialog; binary shows a hex head and
    /// says so; encrypted/link entries surface the refusal.
    fn open_preview(&mut self) {
        if self.preview.is_none() && self.prompt.is_none() && self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        let Some(&index) = self.selected.first() else {
            self.status = "Select an entry first, then Preview.".into();
            return;
        };
        match self.try_preview(index, None) {
            Ok(()) => {}
            Err(e) if password_required(&e) => {
                let name = self.doc.entries[index].name.clone();
                let detail = format!(
                    "{name} in {} is password-protected. Enter the archive password to preview it.",
                    self.doc.display_name
                );
                self.show_prompt(Pending::Preview { index, name }, detail);
            }
            Err(e) => {
                let name = self.doc.entries[index].name.clone();
                self.preview = Some((name, vec![format!("Preview unavailable: {e}")]));
            }
        }
    }
    fn try_preview(&mut self, index: usize, password: Option<&[u8]>) -> ArchiveResult<()> {
        let name = self.doc.entries[index].name.clone();
        let lines = match self
            .doc
            .preview_entry_with_password(index, 64 * 1024, password)?
        {
            EntryPreview::Directory => {
                vec!["Directory entry - nothing to preview.".to_string()]
            }
            EntryPreview::Text {
                text,
                truncated,
                total_bytes,
            } => {
                let mut lines: Vec<String> = text.lines().take(20).map(|l| l.to_string()).collect();
                if lines.is_empty() {
                    lines.push("(empty file)".into());
                }
                if truncated || text.lines().count() > 20 {
                    lines.push(format!(
                        "... preview truncated ({} total)",
                        format_size(total_bytes)
                    ));
                }
                lines
            }
            EntryPreview::Binary {
                hex_head,
                total_bytes,
            } => vec![
                format!("Binary entry ({}). First bytes:", format_size(total_bytes)),
                hex_head,
            ],
        };
        self.preview = Some((name, lines));
        Ok(())
    }

    /// Inspect dialog lines: structural probe + listing health
    /// + create-queue preflight, all engine-computed.
    fn inspect_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("Archive: {}", self.doc.display_name),
            format!(
                "Format: {} · {}",
                self.doc.format.label(),
                format_size(self.doc.archive_size)
            ),
            format!("Entries: {}", self.doc.entries.len()),
        ];
        if self.doc.volume_count > 1 {
            lines.push(format!(
                "Split archive: {} volumes joined",
                self.doc.volume_count
            ));
        }
        for recent in self.prefs.recent.iter().take(5) {
            lines.push(format!("Recent: {}", recent.display()));
        }
        let probe = &self.doc.probe;
        if let Some(z) = &probe.zip {
            lines.push(format!(
                "ZIP: {} entries in central directory{}",
                z.entries_total,
                if z.zip64 { " · ZIP64" } else { "" }
            ));
            if z.multi_disk {
                lines.push("Multi-disk archive: other volumes are required.".into());
            }
            if let Some(n) = z.encrypted_entries {
                lines.push(format!("Encrypted entries: {n} (ZIP/WinZip AES, 7z/RAR5 AES-256, RAR4 AES-128 incl. solid; ZIP strong not)"));
            }
        }
        if let Some(t) = &probe.tar {
            lines.push(format!(
                "TAR {}: {} headers, {} bad checksums{}",
                t.variant.label(),
                t.headers_scanned,
                t.bad_checksums,
                if t.truncated { " · truncated" } else { "" }
            ));
        }
        if let Some(g) = &probe.gzip {
            lines.push(format!(
                "Gzip header: {}",
                g.original_name
                    .clone()
                    .unwrap_or_else(|| "no original name".into())
            ));
        }
        if let Some(container) = probe.container {
            lines.push(format!("Container: {container} (read-only format)"));
        }
        lines.extend(self.doc.package_lines());
        if let Some(split) = &probe.split {
            lines.push(format!(
                "Split volume: {} ({})",
                split.base_name, split.scheme
            ));
        }
        if probe.needs_other_volumes() {
            lines.push("This file alone cannot be extracted.".into());
        }
        for w in &probe.warnings {
            lines.push(format!("Warning: {w}"));
        }
        let health = analyze_listing(&self.doc.entries);
        lines.push(format!("Listing health: {}", health.summary()));
        for name in health.nested_archives.iter().take(3) {
            lines.push(format!("{}: {name}", tr(self.locale, "nested_archive")));
        }
        for name in health.extreme_ratio.iter().take(3) {
            lines.push(format!("Extreme compression ratio: {name}"));
        }
        for name in health.windows_hostile.iter().take(3) {
            lines.push(format!("Windows-hostile name: {name}"));
        }
        for (name, size) in health.largest.iter().take(3) {
            lines.push(format!("Largest: {name} ({})", format_size(*size)));
        }
        match self.queue.expand() {
            Ok((items, warnings)) => {
                let pf = preflight_create(&items);
                lines.push(format!("Create queue preflight: {}", pf.summary()));
                for w in warnings.iter().take(3) {
                    lines.push(format!("Queue warning: {w}"));
                }
            }
            Err(e) => lines.push(format!("Create queue preflight unavailable: {e}")),
        }
        if self.is_sample {
            lines.push("Sample archive: probe values are illustrative.".into());
        }
        lines
    }
    /// Set the theme directly (the Light/Dark/Glass segmented
    /// control); no cycling through the other themes.
    fn set_theme(&mut self, kind: ThemeKind) {
        self.theme = self.a11y.theme(kind);
        self.status = format!("{} theme.", self.theme_label());
    }
    fn cycle_theme(&mut self) {
        let next = match self.theme.kind {
            ThemeKind::Light => ThemeKind::Dark,
            ThemeKind::Dark => ThemeKind::Glass,
            ThemeKind::Glass => ThemeKind::Light,
        };
        self.set_theme(next);
    }
    fn theme_label(&self) -> &'static str {
        match self.theme.kind {
            ThemeKind::Light => tr(self.locale, "light"),
            ThemeKind::Dark => tr(self.locale, "dark"),
            ThemeKind::Glass => tr(self.locale, "glass"),
        }
    }

    /// Select one entry (single-select) and describe it in the
    /// status bar, exactly as a row click always has.
    fn select_entry(&mut self, index: usize) {
        let Some(entry) = self.doc.entries.get(index) else {
            return;
        };
        self.selected = vec![index];
        self.status = format!(
            "{} — {} · {}{}{}",
            entry.name,
            format_size(entry.size),
            entry.method,
            if entry.detail.is_empty() {
                String::new()
            } else {
                format!(" · {}", entry.detail)
            },
            if entry.encryption.is_encrypted() {
                " — password-protected; Preview, Extract and Test will prompt for its password"
            } else {
                ""
            }
        );
    }

    fn open_inspect(&mut self) {
        if self.return_focus.is_none() {
            self.return_focus = self.a11y.focused_id().map(str::to_string);
        }
        self.inspect = true;
        self.status = "Inspect: probe, listing health and create preflight. Esc closes.".into();
    }

    /// The one activation path: pointer clicks, keyboard
    /// Enter/Space and AT commands all land here, so the three
    /// input paths cannot diverge.
    fn activate(&mut self, id: &str) {
        if let Some(n) = id.strip_prefix("entry:") {
            if let Ok(index) = n.parse::<usize>() {
                self.select_entry(index);
            }
            return;
        }
        if let Some(n) = id.strip_prefix("queue-remove:") {
            if let Ok(i) = n.parse::<usize>() {
                if i < self.queue.items.len() {
                    let name = self.queue.items[i].archive_name.clone();
                    self.queue.remove(i);
                    self.status = format!("Removed {name} from the create queue.");
                }
            }
            return;
        }
        match id {
            "extract-all" => self.extract(false),
            "extract-selected" => self.extract(true),
            "test" => self.test(),
            "inspect" => self.open_inspect(),
            "convert" => self.open_convert(),
            "convert-scope" => {
                self.convert_selected_only = !self.convert_selected_only;
                self.status = if self.convert_selected_only {
                    format!(
                        "Convert scope: {} selected entr{}.",
                        self.selected.len(),
                        if self.selected.len() == 1 { "y" } else { "ies" }
                    )
                } else {
                    "Convert scope: all entries.".into()
                };
            }
            "convert-format" => {
                self.spec.format = self.spec.format.next();
                self.persist_prefs();
                self.status = format!("Convert to {}.", self.spec.format.label());
            }
            "convert-level" => {
                self.spec.level = self.spec.level.next();
                self.persist_prefs();
                self.status = format!("Compression level: {}.", self.spec.level.label());
            }
            "convert-run" => self.run_convert(),
            "edit" => self.open_edit(),
            "edit-rename" => self.edit_rename_selected(),
            "edit-delete" => self.edit_delete_selected(),
            "edit-add-queued" => self.edit_add_queued(),
            "edit-close" => {
                self.edit_dialog = false;
                self.status = "Edit closed — nothing written.".into();
            }
            "edit-rename-field" => {}
            "convert-cancel" => {
                self.convert_dialog = false;
                self.status = "Convert cancelled — nothing written.".into();
            }
            "format" => {
                self.spec.format = self.spec.format.next();
                self.persist_prefs();
                self.status = format!("New archives will be {}.", self.spec.format.label());
            }
            "level" => {
                self.spec.level = self.spec.level.next();
                self.persist_prefs();
                self.status = format!("Compression level: {}.", self.spec.level.label());
            }
            "create" => self.create(),
            "clear-queue" => {
                self.queue.clear();
                self.status = "Create queue cleared.".into();
            }
            "theme" => self.cycle_theme(),
            "theme:light" => self.set_theme(ThemeKind::Light),
            "theme:dark" => self.set_theme(ThemeKind::Dark),
            "theme:glass" => self.set_theme(ThemeKind::Glass),
            "filter" => {
                self.filter_focused = true;
                self.status = "Filter entries: type to narrow the listing, Esc clears.".into();
            }
            "sort" => self.cycle_sort(),
            "preview" => self.open_preview(),
            "overwrite" => self.cycle_overwrite(),
            "inspect-close" => self.inspect = false,
            "preview-close" => self.preview = None,
            "password-field" => {}
            "password-unlock" => self.submit_prompt(),
            "password-cancel" => self.cancel_prompt(),
            _ => {}
        }
    }

    /// After keyboard/AT focus moves: selection follows focus
    /// in the entry list, and the filter field's typing focus
    /// tracks a11y focus.
    fn after_focus_move(&mut self, outcome: A11yKeyOutcome) {
        if let A11yKeyOutcome::Focused(id) = outcome {
            self.filter_focused = id == "filter";
            if let Some(n) = id.strip_prefix("entry:") {
                if let Ok(index) = n.parse::<usize>() {
                    self.select_entry(index);
                }
            }
        }
    }

    /// Move entry selection by `delta` visible rows (legacy
    /// arrows / paging past the registered window), scrolling
    /// so the row registers next frame and focus follows it.
    fn move_selection(&mut self, delta: isize) {
        let entries = self.visible();
        if entries.is_empty() {
            return;
        }
        let cur = self
            .selected
            .first()
            .and_then(|sel| entries.iter().position(|e| e.index == *sel))
            .unwrap_or(0);
        let next = (cur as isize + delta).clamp(0, entries.len() as isize - 1) as usize;
        let index = entries[next].index;
        self.select_entry(index);
        if next < self.scroll {
            self.scroll = next;
        } else if next >= self.scroll + 12 {
            self.scroll = next - 11;
        }
        self.pending_focus = Some(format!("entry:{index}"));
    }

    /// Drain AT commands queued by the bridge (AT-SPI Action /
    /// EditableText / Selection, issue #9) through the same
    /// activation paths as keyboard input. The password field
    /// accepts SetText into the masked prompt buffer only; its
    /// contents are never published back. Returns true when
    /// anything changed.
    fn poll_a11y_commands(&mut self) -> bool {
        let commands = self.a11y_shared.drain_commands();
        if commands.is_empty() {
            return false;
        }
        for command in commands {
            match command {
                ui::A11yCommand::Activate { action_id } => {
                    let disabled = self
                        .hits
                        .entries()
                        .find(|(_, id, _)| *id == action_id)
                        .map(|(_, _, meta)| meta.disabled)
                        .unwrap_or(true);
                    if !disabled {
                        self.a11y.pointer_focus(&action_id);
                        self.activate(&action_id);
                    }
                }
                ui::A11yCommand::Focus { action_id } => {
                    if self.a11y.focus(&action_id) {
                        self.after_focus_move(A11yKeyOutcome::Focused(action_id));
                    }
                }
                ui::A11yCommand::SetText { action_id, text } => match action_id.as_str() {
                    "filter" => {
                        self.filter = text.chars().take(128).collect();
                        self.scroll = 0;
                    }
                    "password-field" => {
                        if let Some(prompt) = &mut self.prompt {
                            prompt.replace(&text);
                        }
                    }
                    "edit-rename-field" => {
                        self.edit_rename = text.chars().take(512).collect();
                    }
                    _ => {}
                },
                ui::A11yCommand::SelectChild {
                    action_id, index, ..
                } => {
                    // Selection containers are the semantic
                    // groups (Archive entries, Create queue):
                    // resolve child index through the tree.
                    let tree = self
                        .a11y
                        .semantic_tree("Crabby Archive", Rect::new(0.0, 0.0, 1280.0, 800.0));
                    let mut stack = vec![&tree];
                    let mut target = None;
                    while let Some(node) = stack.pop() {
                        if node.action_id.as_deref() == Some(action_id.as_str()) {
                            target = node.children.get(index).and_then(|c| c.action_id.clone());
                            break;
                        }
                        stack.extend(node.children.iter());
                    }
                    if let Some(id) = target {
                        self.a11y.pointer_focus(&id);
                        self.activate(&id);
                    }
                }
                // No range values, multi-selection or caret
                // control in Archive: honestly unhandled.
                ui::A11yCommand::SetTextSelection { .. }
                | ui::A11yCommand::SetValue { .. }
                | ui::A11yCommand::SelectAll { .. }
                | ui::A11yCommand::ClearSelection { .. } => {}
            }
        }
        true
    }

    /// Keyboard routing: Tab/Shift+Tab/arrows/Home/End/
    /// PageUp/PageDown move focus through the registered
    /// controls, Alt+letter mnemonics jump, Enter/Space
    /// activates. Legacy shortcuts (E/T/I/P, Ctrl+F, arrows
    /// moving selection when nothing is focused, Esc closing
    /// dialogs / clearing the filter) are preserved. Modal
    /// dialogs trap traversal to their own controls because
    /// only those are registered while open.
    /// Returns true when the key was consumed.
    fn handle_key(&mut self, key: Key, modifiers: Modifiers) -> bool {
        // Modal password prompt owns the keyboard.
        if self.prompt.is_some() {
            match key {
                Key::Escape => {
                    self.cancel_prompt();
                    return true;
                }
                Key::Backspace => {
                    if let Some(prompt) = &mut self.prompt {
                        prompt.backspace();
                    }
                    return true;
                }
                Key::Tab => {
                    let outcome = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    self.after_focus_move(outcome);
                    return true;
                }
                Key::Left | Key::Right | Key::Up | Key::Down | Key::Home | Key::End => {
                    let nav = match key {
                        Key::Left => A11yKey::Left,
                        Key::Right => A11yKey::Right,
                        Key::Up => A11yKey::Up,
                        Key::Down => A11yKey::Down,
                        Key::Home => A11yKey::Home,
                        _ => A11yKey::End,
                    };
                    let outcome = self.a11y.handle_key(nav);
                    self.after_focus_move(outcome);
                    return true;
                }
                Key::Enter | Key::Space => {
                    // Enter on the field (or unfocused) unlocks,
                    // as before; Enter/Space on Cancel cancels.
                    // Space in the field is password text and
                    // arrives as a Text event, never activation.
                    match self.a11y.focused_id() {
                        Some("password-cancel") => self.cancel_prompt(),
                        Some("password-unlock") => self.submit_prompt(),
                        _ if key == Key::Enter => self.submit_prompt(),
                        _ => {}
                    }
                    return true;
                }
                _ => return false,
            }
        }
        if self.preview.is_some() || self.inspect || self.convert_dialog || self.edit_dialog {
            match key {
                Key::Escape => {
                    self.preview = None;
                    self.inspect = false;
                    if self.convert_dialog {
                        self.convert_dialog = false;
                        self.status = "Convert cancelled — nothing written.".into();
                    }
                    if self.edit_dialog {
                        self.edit_dialog = false;
                        self.status = "Edit closed — nothing written.".into();
                    }
                    return true;
                }
                Key::Backspace if self.edit_dialog => {
                    self.edit_rename.pop();
                    return true;
                }
                Key::Tab => {
                    let outcome = self.a11y.handle_key(if modifiers.shift {
                        A11yKey::ShiftTab
                    } else {
                        A11yKey::Tab
                    });
                    self.after_focus_move(outcome);
                    return true;
                }
                Key::Enter | Key::Space => {
                    // In the edit dialog, Enter in the rename
                    // field renames and Space is name text
                    // (arrives as a Text event); buttons still
                    // activate when Tab-focused.
                    if self.edit_dialog
                        && matches!(self.a11y.focused_id(), None | Some("edit-rename-field"))
                    {
                        if key == Key::Enter {
                            self.edit_rename_selected();
                        }
                        return true;
                    }
                    if let A11yKeyOutcome::Activate(id) =
                        self.a11y.handle_key(if key == Key::Enter {
                            A11yKey::Enter
                        } else {
                            A11yKey::Space
                        })
                    {
                        self.activate(&id);
                    }
                    return true;
                }
                Key::Char(c) if self.edit_dialog && !modifiers.ctrl && !modifiers.alt => {
                    // Rename-field typing arrives as Text
                    // events; legacy letter shortcuts stay inert
                    // behind the dialog.
                    let _ = c;
                    return false;
                }
                Key::Char(c) if !modifiers.ctrl && !modifiers.alt => {
                    // Legacy: I toggles inspect closed, P
                    // re-previews; other letters stay inert
                    // behind the dialog.
                    match c.to_ascii_lowercase() {
                        'c' if self.convert_dialog => {
                            self.convert_dialog = false;
                            self.status = "Convert cancelled — nothing written.".into();
                            return true;
                        }
                        'i' if self.inspect && self.preview.is_none() => {
                            self.inspect = false;
                            return true;
                        }
                        'p' if !self.inspect => {
                            self.open_preview();
                            return true;
                        }
                        _ => return false,
                    }
                }
                _ => return false,
            }
        }
        match key {
            Key::Escape if self.filter_focused => {
                self.filter_focused = false;
                self.filter.clear();
                self.scroll = 0;
                true
            }
            Key::Backspace if self.filter_focused => {
                self.filter.pop();
                self.scroll = 0;
                true
            }
            Key::Tab => {
                let outcome = self.a11y.handle_key(if modifiers.shift {
                    A11yKey::ShiftTab
                } else {
                    A11yKey::Tab
                });
                self.after_focus_move(outcome);
                true
            }
            Key::Left
            | Key::Right
            | Key::Up
            | Key::Down
            | Key::Home
            | Key::End
            | Key::PageUp
            | Key::PageDown => {
                let focused = self.a11y.focused_id().map(str::to_string);
                let in_entries = focused
                    .as_deref()
                    .map(|id| id.starts_with("entry:"))
                    .unwrap_or(false);
                // Paging in the entry list moves selection by
                // a screenful and scrolls, registered or not.
                if in_entries && matches!(key, Key::PageUp | Key::PageDown) {
                    self.move_selection(if key == Key::PageDown { 12 } else { -12 });
                    return true;
                }
                if focused.is_none() {
                    // Legacy: arrows move the selection.
                    match key {
                        Key::Down => self.move_selection(1),
                        Key::Up => self.move_selection(-1),
                        Key::PageDown => self.move_selection(12),
                        Key::PageUp => self.move_selection(-12),
                        _ => return false,
                    }
                    return true;
                }
                let nav = match key {
                    Key::Left => A11yKey::Left,
                    Key::Right => A11yKey::Right,
                    Key::Up => A11yKey::Up,
                    Key::Down => A11yKey::Down,
                    Key::Home => A11yKey::Home,
                    Key::End => A11yKey::End,
                    Key::PageUp => A11yKey::PageUp,
                    _ => A11yKey::PageDown,
                };
                let outcome = self.a11y.handle_key(nav);
                match outcome {
                    A11yKeyOutcome::Focused(_) => self.after_focus_move(outcome),
                    // At the edge of the registered entry
                    // window: scroll one row further so
                    // keyboard users can reach every entry.
                    A11yKeyOutcome::Trapped | A11yKeyOutcome::Unhandled if in_entries => {
                        match key {
                            Key::Down => self.move_selection(1),
                            Key::Up => self.move_selection(-1),
                            _ => {}
                        }
                    }
                    _ => {}
                }
                true
            }
            Key::Enter | Key::Space => {
                // Space/Enter in the filter field is text /
                // inert, never activation of another control.
                if self.filter_focused {
                    return key == Key::Enter;
                }
                match self.a11y.handle_key(if key == Key::Enter {
                    A11yKey::Enter
                } else {
                    A11yKey::Space
                }) {
                    A11yKeyOutcome::Activate(id) => {
                        self.activate(&id);
                        true
                    }
                    _ => false,
                }
            }
            Key::Char(c) if modifiers.alt && !modifiers.ctrl => {
                let outcome = self.a11y.handle_key(A11yKey::AccessKey(c));
                let moved = matches!(outcome, A11yKeyOutcome::Focused(_));
                self.after_focus_move(outcome);
                moved
            }
            Key::Char(c) if modifiers.ctrl && c.eq_ignore_ascii_case(&'f') => {
                self.filter_focused = true;
                self.a11y.focus("filter");
                true
            }
            Key::Char(c) if !self.filter_focused && !modifiers.ctrl && !modifiers.alt => {
                match c.to_ascii_lowercase() {
                    'e' => {
                        self.extract(false);
                        true
                    }
                    't' => {
                        self.test();
                        true
                    }
                    'i' => {
                        self.open_inspect();
                        true
                    }
                    'p' => {
                        self.open_preview();
                        true
                    }
                    'c' => {
                        self.open_convert();
                        true
                    }
                    'd' => {
                        self.open_edit();
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

// ---------- layout ----------
/// Rebuild the semantic hit registry for this frame, in Tab
/// order. Modal dialogs register only their own controls, so
/// keyboard traversal and AT browse are contained while open;
/// the background is represented by the disabled dialog node.
fn build_hits(app: &mut App, w: f32, h: f32) {
    app.hits.clear();
    if let Some(prompt) = &app.prompt {
        let (d, field, unlock, cancel) = prompt_rects(w, h, prompt.error().is_some());
        let mut label = format!("{}: {}", prompt.title, prompt.detail);
        if let Some(error) = prompt.error() {
            label.push_str(&format!(" {error}"));
        }
        if prompt.attempts() > 0 {
            label.push_str(&format!(" Attempt {}.", prompt.attempts() + 1));
        }
        app.hits.push_semantic(
            d,
            "password-dialog",
            HitMeta::button(label).role(ui::Role::Dialog).disabled(true),
        );
        // Name carries only a character count: the password
        // itself never reaches the semantics tree.
        app.hits.push_semantic(
            field,
            "password-field",
            HitMeta::button(format!(
                "Archive password, {} characters entered",
                prompt.char_count()
            ))
            .role(ui::Role::TextField),
        );
        app.hits
            .push_semantic(cancel, "password-cancel", HitMeta::button("Cancel"));
        app.hits
            .push_semantic(unlock, "password-unlock", HitMeta::button("Unlock"));
        return;
    }
    if let Some((name, lines)) = &app.preview {
        let d = preview_rect(lines.len(), w, h);
        app.hits.push_semantic(
            d,
            "preview-dialog",
            HitMeta::button(format!("Preview: {name}"))
                .role(ui::Role::Dialog)
                .disabled(true),
        );
        app.hits.push_semantic(
            dialog_close_rect(d),
            "preview-close",
            HitMeta::button("Close preview"),
        );
        return;
    }
    if app.convert_dialog {
        let (d, scope, format, level, cancel, run) = convert_rects(w, h);
        let plan = app.convert_plan();
        app.hits.push_semantic(
            d,
            "convert-dialog",
            HitMeta::button(format!(
                "Convert {} to {}: {}",
                app.doc.display_name,
                app.spec.format.label(),
                plan.summary()
            ))
            .role(ui::Role::Dialog)
            .disabled(true),
        );
        app.hits.push_semantic(
            scope,
            "convert-scope",
            HitMeta::button(if app.convert_selected_only {
                format!("Scope: {} selected entries", app.selected.len())
            } else {
                "Scope: all entries".to_string()
            }),
        );
        app.hits.push_semantic(
            format,
            "convert-format",
            HitMeta::button(format!("Format: {}", app.spec.format.label())),
        );
        app.hits.push_semantic(
            level,
            "convert-level",
            HitMeta::button(format!("Level: {}", app.spec.level.label())),
        );
        app.hits
            .push_semantic(cancel, "convert-cancel", HitMeta::button("Cancel"));
        app.hits.push_semantic(
            run,
            "convert-run",
            HitMeta::button(format!("Convert to {}", app.spec.format.label()))
                .disabled(!plan.is_ready()),
        );
        return;
    }
    if app.edit_dialog {
        let (d, field, rename, delete, add, close) = edit_rects(w, h);
        let selected_name = app
            .selected
            .first()
            .and_then(|i| app.doc.entries.get(*i))
            .map(|e| e.name.clone())
            .unwrap_or_else(|| "no entry selected".into());
        app.hits.push_semantic(
            d,
            "edit-dialog",
            HitMeta::button(format!(
                "Edit {}: rename or delete selected entries, or add queued files. Writes {} as {}; the original is never overwritten.",
                app.doc.display_name,
                app.edit_out_path().display(),
                app.edit_spec().format.label()
            ))
            .role(ui::Role::Dialog)
            .disabled(true),
        );
        app.hits.push_semantic(
            field,
            "edit-rename-field",
            HitMeta::button(format!("New name for {selected_name}: {}", app.edit_rename))
                .role(ui::Role::TextField),
        );
        app.hits.push_semantic(
            rename,
            "edit-rename",
            HitMeta::button("Rename selected entry").disabled(app.selected.is_empty()),
        );
        app.hits.push_semantic(
            delete,
            "edit-delete",
            HitMeta::button(format!(
                "Delete {} selected entr{}",
                app.selected.len(),
                if app.selected.len() == 1 { "y" } else { "ies" }
            ))
            .disabled(app.selected.is_empty()),
        );
        app.hits.push_semantic(
            add,
            "edit-add-queued",
            HitMeta::button(format!(
                "Add {} queued file(s) to the archive",
                app.queue.ready_count()
            ))
            .disabled(app.queue.ready_count() == 0),
        );
        app.hits
            .push_semantic(close, "edit-close", HitMeta::button("Close"));
        return;
    }
    if app.inspect {
        let d = inspect_rect(app, w, h);
        app.hits.push_semantic(
            d,
            "inspect-dialog",
            HitMeta::button("Inspect archive")
                .role(ui::Role::Dialog)
                .disabled(true),
        );
        app.hits.push_semantic(
            dialog_close_rect(d),
            "inspect-close",
            HitMeta::button("Close inspect dialog"),
        );
        return;
    }
    // Command bar, left to right, then the theme segments.
    for (btn, r, label, _) in buttons(w, app) {
        let (id, meta) = match btn {
            Btn::ExtractAll => (
                "extract-all",
                HitMeta::button(label).access_key('e').shortcut("E"),
            ),
            Btn::ExtractSelected => (
                "extract-selected",
                HitMeta::button(label).disabled(app.selected.is_empty()),
            ),
            Btn::Test => ("test", HitMeta::button(label).access_key('t').shortcut("T")),
            Btn::Inspect => (
                "inspect",
                HitMeta::button(label).access_key('i').shortcut("I"),
            ),
            Btn::Convert => (
                "convert",
                HitMeta::button(label)
                    .access_key('c')
                    .shortcut("C")
                    .disabled(app.doc.entries.is_empty()),
            ),
            Btn::Format => ("format", HitMeta::button(label)),
            Btn::Level => ("level", HitMeta::button(label)),
            Btn::Create => (
                "create",
                HitMeta::button(format!("Create Archive, {} ready", app.queue.ready_count()))
                    .disabled(app.queue.ready_count() == 0),
            ),
            Btn::ClearQueue => (
                "clear-queue",
                HitMeta::button(label).disabled(app.queue.items.is_empty()),
            ),
        };
        app.hits.push_semantic(r, id, meta);
    }
    // Theme segmented control: three radio segments, each
    // setting its theme directly (selected = current theme).
    for (kind, r, label) in theme_segments(w, app) {
        let id = match kind {
            ThemeKind::Light => "theme:light",
            ThemeKind::Dark => "theme:dark",
            ThemeKind::Glass => "theme:glass",
        };
        app.hits.push_semantic(
            r,
            id,
            HitMeta::button(format!("{}: {label}", tr(app.locale, "theme")))
                .selected(app.theme.kind == kind),
        );
    }
    // Create-queue remove controls (visible rows only).
    {
        let side = sidebar_rect(h);
        let first = queue_first_baseline(h);
        for (i, item) in app.queue.items.iter().take(9).enumerate() {
            let baseline = first + i as f32 * 24.0 * scale_s();
            let remove = Rect::new(
                side.right() - 32.0,
                baseline - 16.0 * scale_s(),
                20.0 * scale_s(),
                20.0 * scale_s(),
            );
            app.hits.push_semantic(
                remove,
                format!("queue-remove:{i}"),
                HitMeta::button(format!(
                    "Remove {} from the create queue",
                    item.archive_name
                ))
                .group("Create queue"),
            );
        }
    }
    // Listing controls.
    {
        let (filter, sort_b, preview_b, edit_b, overwrite_b) = listing_controls(w);
        let filter_label = if app.filter.is_empty() {
            tr(app.locale, "filter_hint").to_string()
        } else {
            format!("Filter entries: {}", app.filter)
        };
        app.hits.push_semantic(
            filter,
            "filter",
            HitMeta::button(filter_label)
                .role(ui::Role::TextField)
                .access_key('f')
                .shortcut("Ctrl+F"),
        );
        app.hits.push_semantic(
            sort_b,
            "sort",
            HitMeta::button(format!("Sort: {}", app.sort_label())),
        );
        app.hits.push_semantic(
            preview_b,
            "preview",
            HitMeta::button("Preview")
                .access_key('p')
                .shortcut("P")
                .disabled(app.selected.is_empty()),
        );
        app.hits.push_semantic(
            edit_b,
            "edit",
            HitMeta::button(tr(app.locale, "edit"))
                .access_key('d')
                .shortcut("D")
                .disabled(app.doc.entries.is_empty()),
        );
        app.hits.push_semantic(
            overwrite_b,
            "overwrite",
            HitMeta::button(format!("Extract: {}", app.overwrite_label())),
        );
    }
    // Visible entry rows as a roving list; selection state
    // mirrors the painted selection (multi-select included).
    {
        let table = table_rect(w, h);
        let entries = app.visible();
        let visible = ((table.height() - 48.0 * scale_s()) / row_h())
            .floor()
            .max(1.0) as usize;
        let start = app.scroll.min(entries.len().saturating_sub(1));
        for (vi, entry) in entries.iter().skip(start).take(visible).enumerate() {
            let ry = table.y() + 42.0 * scale_s() + vi as f32 * row_h();
            let row = Rect::new(table.x() + 8.0, ry, table.width() - 16.0, row_h() - 2.0);
            let label = if entry.is_dir {
                format!("{}, folder", entry.name)
            } else {
                format!(
                    "{}, {}, {}, {}",
                    entry.name,
                    format_size(entry.size),
                    entry.method,
                    entry.encryption.label()
                )
            };
            app.hits.push_semantic(
                row,
                format!("entry:{}", entry.index),
                HitMeta::button(label)
                    .role(ui::Role::ListItem)
                    .group("Archive entries")
                    .selected(app.selected.contains(&entry.index)),
            );
        }
    }
    // Status bar: announced, never a Tab stop.
    app.hits.push_semantic(
        status_pill_rect(w, h),
        "status",
        HitMeta::button(app.status.clone())
            .role(ui::Role::StatusBar)
            .disabled(true),
    );
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    build_hits(app, w, h);
    // Design tokens + shared palette derived once per frame
    // (cached derivation; no per-button/per-row rebuilds).
    let design = app.design();
    let high_contrast = app.high_contrast();
    let pal = design.pal(&app.a11y, high_contrast);
    let ctx = DrawCtx {
        design,
        pal,
        w,
        h,
        high_contrast,
    };
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    chrome::draw_background_and_title(app, text, &mut p, &ctx);
    command_bar::draw_command_bar(app, text, &mut p, &ctx);
    sidebar::draw_sidebar(app, text, &mut p, &ctx);
    content::draw_content(app, text, &mut p, &ctx);
    dialogs::draw_dialogs(app, text, &mut p, &ctx);
    chrome::draw_status_pill(app, text, &mut p, &ctx);

    // One registry for pointer, keyboard and AT: sync this
    // frame's controls, fix modal/return focus, paint the ring
    // on top, publish the audited snapshot for the AT-SPI
    // bridge (issue #9). Publishing never blocks drawing.
    app.a11y.sync_hits(&app.hits);
    if let Some(id) = app.pending_focus.take() {
        app.a11y.focus(&id);
    }
    let modal_focus = if app.prompt.is_some() {
        Some("password-field")
    } else if app.convert_dialog {
        // Run when the plan is ready, Cancel when it is not
        // (Run is disabled then and cannot take focus).
        Some(if app.convert_plan().is_ready() {
            "convert-run"
        } else {
            "convert-cancel"
        })
    } else if app.preview.is_some() {
        Some("preview-close")
    } else if app.inspect {
        Some("inspect-close")
    } else {
        None
    };
    match modal_focus {
        Some(first) => {
            let inside = app
                .a11y
                .focused_id()
                .map(|id| app.hits.entries().any(|(_, hid, _)| hid == id))
                .unwrap_or(false);
            if !inside {
                app.a11y.focus(first);
            }
        }
        None => {
            if app.a11y.focused_id().is_none() {
                if let Some(id) = app.return_focus.take() {
                    app.a11y.focus(&id);
                }
            } else {
                app.return_focus = None;
            }
        }
    }
    app.a11y.draw_focus_ring(&mut p, &pal);
    if let (Some(node), _issues) = app
        .a11y
        .publish("Crabby Archive", Rect::new(0.0, 0.0, w, h))
    {
        app.a11y_shared.set(node);
    }
}

fn click(app: &mut App, x: f32, y: f32, _w: f32, _h: f32, ctrl: bool) {
    let pt = Point::new(x, y);
    // The registry from the last drawn frame is the single
    // source: topmost hit wins, disabled controls ignore
    // pointer clicks (announced disabled to AT instead).
    let hit = app.hits.hit(pt).map(str::to_string).filter(|id| {
        !app.hits
            .entries()
            .find(|(_, hid, _)| hid == id)
            .map(|(_, _, meta)| meta.disabled)
            .unwrap_or(true)
    });
    if app.prompt.is_some() {
        // Modal: only the prompt's own controls respond;
        // backdrop clicks never dismiss or leak through.
        if let Some(id) = hit {
            app.a11y.pointer_focus(&id);
            app.activate(&id);
        }
        return;
    }
    if app.convert_dialog {
        // Modal with real controls: only its own buttons
        // respond; backdrop clicks never dismiss or leak.
        if let Some(id) = hit {
            app.a11y.pointer_focus(&id);
            app.activate(&id);
        }
        return;
    }
    if app.preview.is_some() || app.inspect {
        // Legacy: clicking anywhere dismisses; the Close
        // button is the keyboard/AT path to the same action.
        app.preview = None;
        app.inspect = false;
        return;
    }
    let Some(id) = hit else {
        app.filter_focused = false;
        return;
    };
    // Focus follows the pointer so a following Tab continues
    // from the clicked control.
    app.a11y.pointer_focus(&id);
    app.filter_focused = id == "filter";
    if ctrl {
        if let Some(n) = id.strip_prefix("entry:") {
            if let Ok(index) = n.parse::<usize>() {
                if let Some(pos) = app.selected.iter().position(|i| *i == index) {
                    app.selected.remove(pos);
                } else {
                    app.selected.push(index);
                }
                if app.selected.len() > 1 {
                    app.status = format!("{} entries selected for extraction.", app.selected.len());
                } else if app.selected.len() == 1 {
                    let only = app.selected[0];
                    app.select_entry(only);
                } else {
                    app.status = "No entries selected.".into();
                }
                return;
            }
        }
    }
    app.activate(&id);
}

fn parse_args() -> (Theme, Option<PathBuf>, Locale) {
    let mut theme = suite::theme_for(ThemeKind::Light);
    let mut path = None;
    let mut locale = Locale::from_env();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!(
                    "Crabby Archive — archive manager on the Crabby engine\n\
                     Usage: crabby-archive [--theme light|dark|glass] [--locale en|fr|de|es] [ARCHIVE]\n\
                     Keys: Tab/Shift+Tab focus, arrows in lists, Enter/Space activate,\n\
                     Alt+E/T/I/P/C/F mnemonics, E extract, T test, I inspect, P preview, C convert,\n\
                     Ctrl+F filter, Esc closes dialogs / clears filter."
                );
                std::process::exit(0);
            }
            "--locale" => match args.next().as_deref().and_then(Locale::parse) {
                Some(l) => locale = l,
                None => {
                    eprintln!("crabby-archive: --locale expects en|fr|de|es");
                    std::process::exit(2);
                }
            },
            "--theme" => match args.next().as_deref() {
                Some("dark") => theme = suite::theme_for(ThemeKind::Dark),
                Some("glass") => theme = suite::theme_for(ThemeKind::Glass),
                _ => theme = suite::theme_for(ThemeKind::Light),
            },
            other if !other.starts_with('-') => path = Some(PathBuf::from(other)),
            _ => {}
        }
    }
    if let Ok(v) = std::env::var("CRABBY_ARCHIVE_THEME") {
        theme = match v.as_str() {
            "dark" => suite::theme_for(ThemeKind::Dark),
            "glass" => suite::theme_for(ThemeKind::Glass),
            _ => suite::theme_for(ThemeKind::Light),
        };
    }
    (theme, path, locale)
}

/// Screenshot-QA listing states (issue #11), driving the same
/// fields the filter box, Sort cycle, Ctrl+click multi-select
/// and overwrite cycle set. Unknown names change nothing.
fn apply_render_state(app: &mut App, state: Option<&str>) -> bool {
    match state {
        Some("filtered") => {
            app.inspect = false;
            app.filter = "Documents".into();
            app.filter_focused = true;
            app.sort = SortKey::SizeDesc;
            app.status = format!("Sorted by {}.", app.sort_label());
            true
        }
        Some("multi-select") => {
            app.inspect = false;
            app.selected = app
                .doc
                .entries
                .iter()
                .filter(|e| !e.is_dir)
                .take(3)
                .map(|e| e.index)
                .collect();
            app.overwrite = Overwrite::Replace;
            app.status = format!("{} entries selected for extraction.", app.selected.len());
            true
        }
        Some("no-matches") => {
            app.inspect = false;
            app.filter = "no-such-entry".into();
            app.filter_focused = true;
            true
        }
        Some("queue-problems") => {
            // Screenshot QA: a real create queue holding every
            // queue state the sidebar marks — ready files, a
            // duplicate archive name, a missing path, and (on
            // Unix) a symlink that will not be followed. Built
            // through drop_files/add_paths, the same path a
            // real drop takes, so the marks and status are the
            // model's own.
            app.inspect = false;
            app.queue.clear();
            let dir = std::env::temp_dir().join("crabby-archive-queue-qa");
            let a = dir.join("a");
            let b = dir.join("b");
            let _ = std::fs::create_dir_all(&a);
            let _ = std::fs::create_dir_all(&b);
            let report_a = a.join("report.txt");
            let notes = a.join("notes.md");
            let report_b = b.join("report.txt");
            let _ = std::fs::write(&report_a, "quarterly report (sample queue file)\n");
            let _ = std::fs::write(&notes, "# Notes\nSample queue file.\n");
            let _ = std::fs::write(&report_b, "same archive name, other folder\n");
            let mut paths = vec![report_a.clone(), notes, report_b, dir.join("gone.txt")];
            #[cfg(unix)]
            {
                let link = dir.join("link.txt");
                let _ = std::fs::remove_file(&link);
                if std::os::unix::fs::symlink(&report_a, &link).is_ok() {
                    paths.push(link);
                }
            }
            app.drop_files(paths);
            true
        }
        Some("empty-archive") => {
            // Screenshot QA: a real empty ZIP (bare end-of-
            // central-directory record) opened through the
            // same parser as any dropped archive — zero
            // entries, empty listing, health card says so.
            app.inspect = false;
            let mut bytes = b"PK\x05\x06".to_vec();
            bytes.extend_from_slice(&[0u8; 18]);
            match ArchiveDoc::open_bytes("empty.zip".into(), bytes) {
                Ok(doc) => {
                    app.status = format!("Opened {} — {}", doc.display_name, doc.listing_summary());
                    app.doc = doc;
                    app.is_sample = false;
                    app.selected.clear();
                    app.scroll = 0;
                    app.preview = None;
                    true
                }
                Err(_) => false,
            }
        }
        Some("zip64-inspect") => {
            app.doc = sample_zip64_archive();
            app.is_sample = false;
            app.inspect = true;
            app.status = format!(
                "Opened {} — {}",
                app.doc.display_name,
                app.doc.listing_summary()
            );
            true
        }
        Some("split-inspect") => {
            app.doc = sample_split_archive();
            app.is_sample = false;
            app.inspect = true;
            app.status = format!(
                "Opened {} ({} volumes joined) — {}",
                app.doc.display_name,
                app.doc.volume_count,
                app.doc.listing_summary()
            );
            true
        }
        Some("deb-inspect") => {
            // Screenshot QA: synthetic .deb (ar container with
            // nested tar.xz members) through the real parser,
            // inspect dialog showing container + nested lines.
            app.doc = sample_deb_archive();
            app.is_sample = false;
            app.inspect = true;
            app.status = format!(
                "Opened {} — {}",
                app.doc.display_name,
                app.doc.listing_summary()
            );
            true
        }
        Some("tarxz-create") => {
            // Screenshot QA: create queue aimed at TAR.XZ.
            app.inspect = false;
            app.spec.format = CreateFormat::TarXz;
            let dir = std::env::temp_dir().join("crabby-archive-tarxz-qa");
            let _ = std::fs::create_dir_all(&dir);
            let file = dir.join("notes.txt");
            let _ = std::fs::write(&file, "tar.xz create queue (sample)\n".repeat(10));
            app.queue.clear();
            app.drop_files(vec![file]);
            app.status = "New archives will be TAR.XZ.".into();
            true
        }
        Some("filtered-glob") => {
            app.inspect = false;
            app.filter = "*.txt type:file".into();
            app.filter_focused = true;
            true
        }
        Some("drag-over") => {
            // Screenshot QA: the drop-target state the window
            // shows while files hover over it (crab border +
            // highlighted queue hint), exactly as the drag
            // event handler sets it.
            app.inspect = false;
            app.drag_over = true;
            true
        }
        Some("convert") => {
            // Screenshot QA: convert dialog over the sample,
            // all-entries scope, TAR.XZ target.
            app.inspect = false;
            app.spec.format = CreateFormat::TarXz;
            app.open_convert();
            true
        }
        Some("selected") => {
            // Screenshot QA: select the first file entry so the
            // status bar shows its method/detail line.
            app.inspect = false;
            if let Some(entry) = app.doc.entries.iter().find(|e| !e.is_dir) {
                let index = entry.index;
                app.select_entry(index);
            }
            true
        }
        _ => false,
    }
}

fn main() {
    // Shared density/scale/text settings drive chrome text,
    // buttons and rows (Text::load publishes them once too).
    crabby_suite_ui::load_and_publish_density();
    let (theme, path, locale) = parse_args();
    let text = Text::load();
    let mut app = App::new(theme);
    app.locale = locale;
    if app.is_sample {
        app.status = tr(locale, "sample_status").into();
    }
    if let Some(path) = path {
        app.open(path);
    }
    if let Ok(filter) = std::env::var("CRABBY_ARCHIVE_FILTER") {
        app.filter = filter;
        app.filter_focused = true;
    }
    match std::env::var("CRABBY_ARCHIVE_SORT").as_deref() {
        Ok("name") => app.sort = SortKey::Name,
        Ok("size") => app.sort = SortKey::SizeDesc,
        Ok("modified") => app.sort = SortKey::ModifiedDesc,
        _ => {}
    }
    match std::env::var("CRABBY_ARCHIVE_FORMAT").as_deref() {
        Ok("zip") => app.spec.format = CreateFormat::Zip,
        Ok("tar") => app.spec.format = CreateFormat::Tar,
        Ok("tar.gz") => app.spec.format = CreateFormat::TarGz,
        Ok("tar.xz") => app.spec.format = CreateFormat::TarXz,
        Ok("tar.bz2") => app.spec.format = CreateFormat::TarBz2,
        Ok("7z") => app.spec.format = CreateFormat::SevenZip,
        _ => {}
    }
    if std::env::var_os("CRABBY_ARCHIVE_DEMO").is_some() {
        // Screenshot QA: labeled sample + real queued files + test.
        let demo_dir = std::env::temp_dir().join("crabby-archive-demo");
        let _ = std::fs::create_dir_all(&demo_dir);
        let a = demo_dir.join("report.txt");
        let b = demo_dir.join("photo-index.csv");
        let _ = std::fs::write(&a, "quarterly report (sample queue file)\n".repeat(20));
        let _ = std::fs::write(&b, "file,bytes\nbeach.jpg,204800\n");
        app.queue.add_paths(&[a, b]);
        app.test();
        app.inspect = true;
        app.status = format!(
            "{}  ·  Sample archive; drop a real archive to open it.",
            app.status
        );
    }
    match std::env::var("CRABBY_ARCHIVE_DIALOG").as_deref() {
        Ok("preview") => {
            app.inspect = false;
            app.open_preview();
        }
        Ok("inspect") => app.inspect = true,
        Ok("convert") => app.open_convert(),
        Ok("edit") => app.open_edit(),
        Ok("password") | Ok("password-error") => {
            // Screenshot QA: preview the first file entry so an
            // encrypted archive raises the real prompt, then show
            // a dummy masked value (or a rejected attempt) so the
            // masked/error states can be reviewed headless. The
            // dummy is not a credential and unlocks nothing.
            app.inspect = false;
            if let Some(entry) = app.doc.entries.iter().find(|e| !e.is_dir) {
                app.selected = vec![entry.index];
            }
            app.open_preview();
            if let Some(prompt) = &mut app.prompt {
                if std::env::var("CRABBY_ARCHIVE_DIALOG").as_deref() == Ok("password-error") {
                    prompt.reject(
                        "That password was rejected (invalid archive: wrong password for encrypted zip entry). Check it and try again, or Cancel.",
                    );
                } else {
                    prompt.push_str("qa-dummy-password");
                }
            }
        }
        Ok("none") => app.inspect = false,
        _ => {}
    }
    apply_render_state(
        &mut app,
        std::env::var("CRABBY_ARCHIVE_RENDER_STATE").ok().as_deref(),
    );

    if let Ok(path) = std::env::var("CRABBY_ARCHIVE_RENDER") {
        // Logical window defaults to 1280x800 and is set by
        // CRABBY_ARCHIVE_RENDER_SIZE (strict parse, refused
        // rather than guessed); the framebuffer grows with
        // the UI/display scale (CRABBY_UI_SCALE), like a
        // HiDPI window, so scale QA shots carry real physical
        // pixels instead of an upscaled 100% render.
        let logical = match std::env::var("CRABBY_ARCHIVE_RENDER_SIZE") {
            Ok(v) => match parse_render_size(&v) {
                Some(size) => size,
                None => {
                    eprintln!(
                        "crabby-archive: CRABBY_ARCHIVE_RENDER_SIZE must be <w>x<h> (640-5120 x 480-2880), got {v:?}"
                    );
                    std::process::exit(2);
                }
            },
            Err(_) => (1280, 800),
        };
        let (w, h, render_scale) =
            render_dimensions_for(logical, crabby_suite_ui::current_density().ui_scale_pct);
        let (lw, lh) = (logical.0 as f32, logical.1 as f32);
        let mut fb = Framebuffer::new(w, h);
        if std::env::var("CRABBY_ARCHIVE_RENDER_STATE").as_deref() == Ok("a11y-focus") {
            app.inspect = false;
            app.status =
                "Keyboard focus on Extract All. Tab moves, Enter or Space activates.".into();
            // Warm draw registers the controls; Tab to Extract
            // All so the focus ring is visible in the shot.
            draw(&mut app, &text, &mut fb, lw, lh, render_scale);
            for _ in 0..24 {
                if app.a11y.focused_id() == Some("extract-all") {
                    break;
                }
                app.handle_key(Key::Tab, Modifiers::NONE);
            }
        }
        draw(&mut app, &text, &mut fb, lw, lh, render_scale);
        // A `.png` path writes PNG (suite encoder), anything
        // else the historical PPM.
        let bytes = if path.to_ascii_lowercase().ends_with(".png") {
            crabby_suite_ui::encode_png_argb(fb.pixels(), w, h)
        } else {
            let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
            for px in fb.pixels() {
                ppm.extend_from_slice(&[
                    ((px >> 16) & 0xff) as u8,
                    ((px >> 8) & 0xff) as u8,
                    (px & 0xff) as u8,
                ]);
            }
            ppm
        };
        if let Some(parent) = PathBuf::from(&path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        std::fs::write(&path, bytes).expect("write render");
        println!("rendered {path}");
        return;
    }

    let config = WindowConfig {
        title: "Crabby Archive".into(),
        width: 1180,
        height: 760,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-archive: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    // AT-SPI bridge (issue #9): serves the published tree and
    // queues Action/EditableText/Selection commands back to
    // the app. Graceful when no a11y bus is present;
    // CRABBY_A11Y_DISABLE=1 opts out, as in Explorer.
    #[cfg(unix)]
    let _a11y_server = if std::env::var_os("CRABBY_A11Y_DISABLE").is_none() {
        Some(ui::atspi_server::spawn(
            ui::atspi_server::AtspiConfig::from_env("Crabby Archive"),
            app.a11y_shared.clone(),
        ))
    } else {
        None
    };
    // Register controls before the first event so an early
    // click/keyboard/AT command already has a registry.
    build_hits(&mut app, w as f32, h as f32);
    app.a11y.sync_hits(&app.hits);
    // Shared damage presenter + pacing: reused buffers
    // hoisted above the loop inside the presenter, identical
    // frames skip present. The pacer only ever delays a
    // present — `dirty` is never cleared without presenting.
    let mut presenter = DamagePresenter::new(w, h);
    let mut pacer = suite::motion::frame_pacer();
    let mut dirty = true;
    // Pointer-motion-only redraws (hover) are paced to
    // display rate; discrete actions present immediately.
    let mut pointer_dirty = false;
    let mut hover_last_tick = Instant::now();
    loop {
        let hover_animating = app
            .hover_fades
            .tick(hover_last_tick.elapsed().as_secs_f32());
        hover_last_tick = Instant::now();
        if hover_animating {
            dirty = true;
        }
        match window.next_event(Duration::from_millis(if hover_animating { 16 } else { 50 })) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                if !dirty {
                    pointer_dirty = true;
                }
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                modifiers,
            }) => {
                click(
                    &mut app,
                    x as f32,
                    y as f32,
                    w as f32,
                    h as f32,
                    modifiers.ctrl,
                );
                dirty = true;
            }
            Some(Event::Text(s)) => {
                if let Some(prompt) = &mut app.prompt {
                    prompt.push_str(&s);
                } else if app.edit_dialog {
                    if app.edit_rename.chars().count() < 512 {
                        app.edit_rename.push_str(&s);
                    }
                } else if app.filter_focused && app.preview.is_none() && !app.inspect {
                    app.filter.push_str(&s);
                    app.scroll = 0;
                }
                dirty = true;
            }
            Some(Event::Wheel { delta_y, .. }) => {
                if app.prompt.is_some() {
                    // Modal prompt: listing does not scroll behind it.
                } else {
                    let max = app.doc.entries.len().saturating_sub(1);
                    if delta_y > 0.0 {
                        app.scroll = (app.scroll + 3).min(max);
                    } else if delta_y < 0.0 {
                        app.scroll = app.scroll.saturating_sub(3);
                    }
                }
                dirty = true;
            }
            Some(Event::DragOver { .. }) => {
                app.drag_over = true;
                dirty = true;
            }
            Some(Event::DragLeave) => {
                app.drag_over = false;
                dirty = true;
            }
            Some(Event::DropFiles { paths, .. }) => {
                if app.prompt.is_some() {
                    app.drag_over = false;
                    app.status =
                        "Finish or cancel the password prompt before dropping files.".into();
                } else {
                    app.drop_files(paths);
                }
                dirty = true;
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => {
                app.handle_key(key, modifiers);
                dirty = true;
            }
            _ => {}
        }
        if app.poll_a11y_commands() {
            dirty = true;
        }
        if dirty {
            if pointer_dirty {
                pacer.request_redraw();
                if let Some(wait) = pacer.wait_duration(Instant::now()) {
                    if !wait.is_zero() {
                        std::thread::sleep(wait);
                    }
                }
            }
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let (pw, ph) = (pw.max(1), ph.max(1));
            draw(
                &mut app,
                &text,
                presenter.frame(pw, ph),
                w as f32,
                h as f32,
                scale,
            );
            let (decision, pixels) = presenter.finish(pw, ph);
            match decision {
                PresentDecision::Skip => {}
                PresentDecision::Region(x, y, rw, rh) => {
                    window.present_region(pixels, pw, ph, (x, y, rw, rh))
                }
                PresentDecision::Full => window.present(pixels, pw, ph),
            }
            pacer.record_present(Instant::now());
            dirty = false;
            pointer_dirty = false;
        }
    }
}

#[cfg(test)]
mod gui_wiring_tests {
    use super::*;

    #[test]
    fn inspect_lines_cover_probe_health_and_preflight() {
        let app = App::new(suite::theme_for(ThemeKind::Light));
        let lines = app.inspect_lines();
        assert!(
            lines.iter().any(|l| l.contains("Listing health")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Create queue preflight")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("Sample archive")),
            "{lines:?}"
        );
    }

    /// Real Info-ZIP traditional-encryption archive (same
    /// known vector as zipcrypto tests; password
    /// "crabby-test-password", entry stored.txt).
    fn encrypted_app() -> App {
        const HEX: &str = "504b03040a0009000000831822585087c1ad280000001c0000000a00000073746f7265642e747874e3e457d16fee93e68b39ed0a0abdbdc572eb1f9f70955b15cffc08d5a7a3d295649bf7fd6bb4f66d504b07085087c1ad280000001c000000504b01021e030a0009000000831822585087c1ad280000001c0000000a0000000000000000000000b0810000000073746f7265642e747874504b0506000000000100010038000000600000000000";
        let bytes: Vec<u8> = (0..HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&HEX[i..i + 2], 16).unwrap())
            .collect();
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.doc = ArchiveDoc::open_bytes("stored.zip".into(), bytes).unwrap();
        app.is_sample = false;
        app.selected = vec![0];
        app
    }

    #[test]
    fn password_prompt_preview_wrong_retry_then_unlock() {
        let mut app = encrypted_app();
        app.open_preview();
        assert!(app.prompt.is_some(), "encrypted preview must prompt");
        assert!(app.preview.is_none());
        // Wrong password: prompt stays, error state, empty field.
        app.prompt.as_mut().unwrap().push_str("wrong-password");
        assert_eq!(app.prompt.as_ref().unwrap().masked(), "\u{2022}".repeat(14));
        app.submit_prompt();
        let prompt = app.prompt.as_ref().expect("retry prompt kept open");
        assert_eq!(prompt.attempts(), 1);
        assert!(prompt.error().unwrap().contains("wrong password"));
        assert!(prompt.is_empty());
        assert!(app.preview.is_none(), "wrong password decrypts nothing");
        assert!(
            !app.status.contains("wrong-password"),
            "status never carries the password"
        );
        // Correct password on retry: preview opens, prompt gone,
        // nothing retained (previewing again prompts again).
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        let (name, lines) = app.preview.clone().unwrap();
        assert_eq!(name, "stored.txt");
        assert!(
            lines.iter().any(|l| l.contains("stored entry contents")),
            "{lines:?}"
        );
        app.preview = None;
        app.open_preview();
        assert!(
            app.prompt.is_some(),
            "password not retained between operations"
        );
    }

    #[test]
    fn password_prompt_cancel_extract_and_test() {
        let mut app = encrypted_app();
        // Extract prompts; cancel writes nothing and says so.
        app.extract(false);
        assert!(app.prompt.is_some(), "encrypted extract must prompt");
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        app.cancel_prompt();
        assert!(app.prompt.is_none());
        assert!(app.status.contains("Extract cancelled"), "{}", app.status);
        assert!(app.status.contains("nothing written"), "{}", app.status);
        assert!(!app.status.contains("crabby-test-password"));
        // Test prompts; wrong password rejects, correct verifies.
        app.test();
        assert!(app.prompt.is_some(), "encrypted test must prompt");
        app.prompt.as_mut().unwrap().push_str("nope");
        app.submit_prompt();
        assert!(app.prompt.is_some(), "wrong test password keeps prompt");
        assert_eq!(app.prompt.as_ref().unwrap().attempts(), 1);
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        assert!(app.status.contains("1 OK"), "{}", app.status);
        // Cancel from the test prompt is honest too.
        app.test();
        assert!(app.prompt.is_some());
        app.cancel_prompt();
        assert!(app.status.contains("not tested"), "{}", app.status);
    }

    #[test]
    fn password_prompt_open_header_encrypted_7z() {
        // Core's header-encrypted 7z fixture (password
        // "header-pw"): opening prompts before any listing.
        let hex: String = include_str!("../../core/src/sevenzip_fixture_aes_header.hex")
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let dir =
            std::env::temp_dir().join(format!("crabby-archive-prompt-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("hdr.7z");
        std::fs::write(&path, bytes).unwrap();

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.open(path.clone());
        assert!(app.prompt.is_some(), "header-encrypted open must prompt");
        assert!(app.is_sample, "nothing opened before unlock");
        app.prompt.as_mut().unwrap().push_str("wrong");
        app.submit_prompt();
        assert!(app.prompt.is_some(), "wrong password keeps prompt");
        assert!(app.is_sample);
        app.prompt.as_mut().unwrap().push_str("header-pw");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        assert!(!app.is_sample);
        assert_eq!(app.doc.entries.len(), 2);
        assert_eq!(app.doc.entries[0].name, "secret.txt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_prompt_clicks_are_modal() {
        let mut app = encrypted_app();
        app.open_preview();
        assert!(app.prompt.is_some());
        draw_frame(&mut app);
        // Backdrop / unrelated clicks do not dismiss.
        click(&mut app, 20.0, 20.0, 1280.0, 800.0, false);
        assert!(app.prompt.is_some());
        // Cancel button cancels.
        let (_, _, _, cancel) = prompt_rects(1280.0, 800.0, false);
        click(
            &mut app,
            cancel.center().x,
            cancel.center().y,
            1280.0,
            800.0,
            false,
        );
        assert!(app.prompt.is_none());
        assert!(app.status.contains("Preview cancelled"), "{}", app.status);
    }

    #[test]
    fn filter_sort_preview_and_overwrite_wiring() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.filter = "readme".into();
        let visible = app.visible();
        assert_eq!(visible.len(), 1);
        assert!(visible[0].name.ends_with("readme.txt"));
        app.filter.clear();
        app.cycle_sort();
        assert_eq!(app.sort, SortKey::Name);
        let names: Vec<String> = app.visible().iter().map(|e| e.name.clone()).collect();
        assert!(names[0].ends_with('/'), "dirs first: {names:?}");
        app.cycle_overwrite();
        assert_eq!(app.overwrite, Overwrite::Replace);
        app.selected = vec![visible[0].index];
        app.open_preview();
        let (name, lines) = app.preview.clone().unwrap();
        assert!(name.ends_with("readme.txt"));
        assert!(lines.iter().any(|l| l.contains("Crabby Archive sample")));
    }

    #[test]
    fn convert_dialog_scope_run_and_modal_clicks() {
        let dir =
            std::env::temp_dir().join(format!("crabby-archive-convert-gui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.doc.path = Some(dir.join("sample-archive.zip"));
        // C opens the dialog; backdrop clicks do not dismiss.
        assert!(app.handle_key(Key::Char('c'), Modifiers::NONE));
        assert!(app.convert_dialog);
        draw_frame(&mut app);
        click(&mut app, 20.0, 20.0, 1280.0, 800.0, false);
        assert!(app.convert_dialog, "modal: backdrop must not dismiss");
        // Scope toggle to selected (one entry preselected), run.
        app.activate("convert-scope");
        assert!(app.convert_selected_only);
        assert_eq!(app.convert_plan().indices.len(), 1);
        app.spec.format = CreateFormat::TarXz;
        app.activate("convert-run");
        assert!(!app.convert_dialog);
        let out = dir.join("sample-archive-converted.tar.xz");
        assert!(out.is_file(), "status: {}", app.status);
        assert!(
            app.status.contains("verified by reopening"),
            "{}",
            app.status
        );
        let converted = ArchiveDoc::open_path(&out).unwrap();
        assert_eq!(converted.entries.len(), 1);
        assert!(converted.test_integrity().is_clean());
        // Esc closes without writing.
        app.open_convert();
        assert!(app.convert_dialog);
        assert!(app.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!app.convert_dialog);
        assert!(app.status.contains("nothing written"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convert_encrypted_prompts_and_warns_output_unencrypted() {
        let dir =
            std::env::temp_dir().join(format!("crabby-archive-convert-enc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut app = encrypted_app();
        app.doc.path = Some(dir.join("stored.zip"));
        app.open_convert();
        assert!(app.convert_plan().encrypted == 1);
        app.activate("convert-run");
        // Prompt carries the de-protection warning up front.
        let prompt = app.prompt.as_ref().expect("encrypted convert prompts");
        assert!(
            prompt.detail.contains("will NOT be password-protected"),
            "{}",
            prompt.detail
        );
        assert!(!dir.join("stored-converted.zip").exists());
        // Wrong password: retry, nothing written.
        app.prompt.as_mut().unwrap().push_str("wrong");
        app.submit_prompt();
        assert!(app.prompt.is_some());
        assert!(!dir.join("stored-converted.zip").exists());
        // Correct: converted, plain, status says so.
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        app.submit_prompt();
        assert!(app.prompt.is_none());
        let out = dir.join("stored-converted.zip");
        assert!(out.is_file(), "status: {}", app.status);
        assert!(
            app.status.contains("NOT password-protected"),
            "{}",
            app.status
        );
        assert!(!ArchiveDoc::open_path(&out).unwrap().has_encrypted());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One drawn frame at screenshot size: registers controls,
    /// syncs focus, publishes the AT tree.
    fn draw_frame(app: &mut App) {
        let text = Text::load();
        let mut fb = Framebuffer::new(1280, 800);
        draw(app, &text, &mut fb, 1280.0, 800.0, 1.0);
    }

    fn drawn_app() -> App {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        draw_frame(&mut app);
        app
    }

    #[test]
    fn tab_traversal_activation_and_mnemonics() {
        let mut app = drawn_app();
        // Tab walks the command bar first, in painted order.
        assert!(app.handle_key(Key::Tab, Modifiers::NONE));
        assert_eq!(app.a11y.focused_id(), Some("extract-all"));
        app.handle_key(Key::Tab, Modifiers::NONE);
        assert_eq!(app.a11y.focused_id(), Some("extract-selected"));
        // Shift+Tab moves backwards.
        app.handle_key(
            Key::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
        );
        assert_eq!(app.a11y.focused_id(), Some("extract-all"));
        // Alt+F mnemonic jumps to the filter and typing focus
        // follows; legacy letters stay inert while filtering.
        app.handle_key(
            Key::Char('f'),
            Modifiers {
                alt: true,
                ..Modifiers::NONE
            },
        );
        assert_eq!(app.a11y.focused_id(), Some("filter"));
        assert!(app.filter_focused);
        // Tab onward reaches the entry list; arrows move
        // selection with focus.
        for _ in 0..8 {
            if app
                .a11y
                .focused_id()
                .map(|id| id.starts_with("entry:"))
                .unwrap_or(false)
            {
                break;
            }
            app.handle_key(Key::Tab, Modifiers::NONE);
            draw_frame(&mut app);
        }
        let first = app.a11y.focused_id().unwrap().to_string();
        assert!(first.starts_with("entry:"), "{first}");
        app.handle_key(Key::Down, Modifiers::NONE);
        let second = app.a11y.focused_id().unwrap().to_string();
        assert_ne!(first, second);
        let index: usize = second.strip_prefix("entry:").unwrap().parse().unwrap();
        assert_eq!(app.selected, vec![index], "selection follows focus");
        // Enter on Sort cycles it through the activate path.
        app.a11y.focus("sort");
        let before = app.sort;
        assert!(app.handle_key(Key::Enter, Modifiers::NONE));
        assert_ne!(app.sort, before);
        // Legacy E/T/I/P still work unfocused-by-filter.
        let mut fresh = drawn_app();
        assert!(fresh.handle_key(Key::Char('i'), Modifiers::NONE));
        assert!(fresh.inspect);
        assert!(fresh.handle_key(Key::Escape, Modifiers::NONE));
        assert!(!fresh.inspect);
    }

    #[test]
    fn atspi_tree_roles_names_audit_and_password_nonleak() {
        let app = drawn_app();
        let (node, issues) = app
            .a11y
            .publish("Crabby Archive", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("published tree");
        let role_name = |id: &str| {
            let n = node
                .find_by_action_id(id)
                .unwrap_or_else(|| panic!("missing node {id}"));
            (
                ui::atspi::AtspiRole::from_role(n.role).name(),
                n.name.clone(),
                n.state.selected,
                n.state.disabled,
            )
        };
        assert_eq!(role_name("extract-all").0, "push button");
        assert_eq!(role_name("filter").0, "entry");
        assert_eq!(role_name("status").0, "status bar");
        assert!(role_name("status").3, "status is not a Tab stop");
        assert!(role_name("create").3, "empty queue disables Create");
        let entry = role_name("entry:1");
        assert_eq!(entry.0, "list item");
        assert!(entry.2, "sample selection announced selected");

        // Password prompt: modal containment + non-leak. The
        // typed password must appear nowhere in the tree.
        let mut app = encrypted_app();
        app.open_preview();
        app.prompt
            .as_mut()
            .unwrap()
            .push_str("crabby-test-password");
        draw_frame(&mut app);
        assert_eq!(
            app.a11y.focused_id(),
            Some("password-field"),
            "focus lands in the dialog"
        );
        let (node, issues) = app
            .a11y
            .publish("Crabby Archive", Rect::new(0.0, 0.0, 1280.0, 800.0));
        assert!(
            issues.iter().all(|i| i.severity != ui::Severity::Error),
            "{issues:?}"
        );
        let node = node.expect("published tree");
        assert!(node.find_by_action_id("extract-all").is_none(), "modal");
        let field = node.find_by_action_id("password-field").unwrap();
        assert_eq!(ui::atspi::AtspiRole::from_role(field.role).name(), "entry");
        assert!(field.name.contains("20 characters"), "{}", field.name);
        let mut stack = vec![&node];
        while let Some(n) = stack.pop() {
            assert!(
                !n.name.contains("crabby-test-password"),
                "password leaked into tree node {}",
                n.name
            );
            stack.extend(n.children.iter());
        }
        // Tab cycles only inside the dialog.
        let mut seen = Vec::new();
        for _ in 0..6 {
            app.handle_key(Key::Tab, Modifiers::NONE);
            seen.push(app.a11y.focused_id().unwrap_or("").to_string());
        }
        assert!(
            seen.iter()
                .all(|id| id.starts_with("password-") && id != "password-dialog"),
            "{seen:?}"
        );
    }

    #[test]
    fn at_commands_route_through_activation() {
        let mut app = drawn_app();
        // SetText on the filter narrows the listing.
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "filter".into(),
            text: "readme".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.visible().len(), 1);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "filter".into(),
            text: String::new(),
        });
        assert!(app.poll_a11y_commands());
        // Selection on the entries group selects that entry.
        draw_frame(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::SelectChild {
            action_id: "group:Archive entries".into(),
            index: 0,
            mode: ui::SelectMode::Replace,
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.selected.len(), 1);
        // Activate on a disabled control is refused.
        let status = app.status.clone();
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "create".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.status, status, "disabled Create must not run");
        // Password SetText lands in the masked buffer only and
        // Unlock via AT decrypts the preview.
        let mut app = encrypted_app();
        app.open_preview();
        draw_frame(&mut app);
        app.a11y_shared.push_command(ui::A11yCommand::SetText {
            action_id: "password-field".into(),
            text: "crabby-test-password".into(),
        });
        assert!(app.poll_a11y_commands());
        assert_eq!(app.prompt.as_ref().unwrap().char_count(), 20);
        app.a11y_shared.push_command(ui::A11yCommand::Activate {
            action_id: "password-unlock".into(),
        });
        assert!(app.poll_a11y_commands());
        assert!(app.prompt.is_none());
        assert!(app.preview.is_some());
        assert!(!app.poll_a11y_commands(), "queue drained");
    }

    #[test]
    fn every_control_named_unique_and_audited() {
        // Normal, inspect, preview and password states: no
        // plain-push controls, unique ids, clean audit.
        let mut states: Vec<App> = Vec::new();
        states.push(drawn_app());
        let mut inspect = drawn_app();
        inspect.open_inspect();
        draw_frame(&mut inspect);
        states.push(inspect);
        let mut preview = drawn_app();
        preview.open_preview();
        draw_frame(&mut preview);
        states.push(preview);
        let mut prompt = encrypted_app();
        prompt.open_preview();
        draw_frame(&mut prompt);
        states.push(prompt);
        for app in &states {
            let mut ids: Vec<&str> = app.hits.entries().map(|(_, id, _)| id).collect();
            for (_rect, id, meta) in app.hits.entries() {
                assert_ne!(meta.label, id, "unnamed control {id}");
                assert!(!meta.label.trim().is_empty(), "{id}");
            }
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), app.hits.len(), "duplicate control ids");
            let (_node, issues) = app
                .a11y
                .publish("Crabby Archive", Rect::new(0.0, 0.0, 1280.0, 800.0));
            assert!(
                issues.iter().all(|i| i.severity != ui::Severity::Error),
                "{issues:?}"
            );
        }
    }

    #[test]
    fn display_scale_dimensions_and_sidebar_grow() {
        // Issue #11: logical window fixed, physical framebuffer
        // and painter scale track the UI-scale percent exactly.
        assert_eq!(render_dimensions(100), (1280, 800, 1.0));
        assert_eq!(render_dimensions(125), (1600, 1000, 1.25));
        assert_eq!(render_dimensions(150), (1920, 1200, 1.5));
        // Sidebar widens sub-linearly and is capped, so scaled
        // info labels fit without starving the listing table.
        assert_eq!(side_width_for(1.0), 272.0);
        assert!(side_width_for(1.25) > side_width_for(1.0));
        assert!(side_width_for(1.5) > side_width_for(1.25));
        assert_eq!(side_width_for(4.0), 360.0);
    }

    #[test]
    fn render_states_drive_real_listing_fields() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("filtered")));
        assert_eq!(app.filter, "Documents");
        assert!(app.filter_focused);
        assert_eq!(app.sort, SortKey::SizeDesc);
        let visible = app.visible();
        assert_eq!(visible.len(), 3, "{visible:?}");
        assert!(visible.iter().all(|e| e.name.contains("Documents")));
        assert!(visible.windows(2).all(|w| w[0].size >= w[1].size));

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("multi-select")));
        assert_eq!(app.selected.len(), 3);
        assert!(app.selected.iter().all(|&i| !app.doc.entries[i].is_dir));
        assert_eq!(app.overwrite, Overwrite::Replace);
        assert!(app.status.contains("3 entries selected"), "{}", app.status);

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("no-matches")));
        assert!(app.visible().is_empty());

        // Leap-2 states: deb inspect, TAR.XZ create, glob filter.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("deb-inspect")));
        assert!(app.inspect);
        assert_eq!(app.doc.entries.len(), 2);
        assert_eq!(app.doc.format, crabby_archive::ArchiveKind::Deb);
        let lines = app.inspect_lines().join("\n");
        assert!(lines.contains("Container: DEB package"), "{lines}");
        assert!(lines.contains("crabby-sample 0.2.0 (amd64)"), "{lines}");
        assert!(lines.contains("never executed"), "{lines}");

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("tarxz-create")));
        assert_eq!(app.spec.format, CreateFormat::TarXz);
        assert_eq!(app.queue.ready_count(), 1);

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("filtered-glob")));
        let visible = app.visible();
        assert!(!visible.is_empty());
        assert!(visible
            .iter()
            .all(|e| !e.is_dir && e.name.ends_with(".txt")));

        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(!apply_render_state(&mut app, Some("bogus")));
        assert!(!apply_render_state(&mut app, None));
        assert!(app.filter.is_empty());
        assert!(!app.drag_over);
        assert!(app.queue.items.is_empty());
    }

    #[test]
    fn render_states_drive_queue_empty_and_drag_over() {
        // Queue problems: every sidebar queue mark, from real
        // files through the real drop path.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("queue-problems")));
        let states: Vec<QueueState> = app.queue.items.iter().map(|i| i.state).collect();
        assert!(states.contains(&QueueState::Ready), "{states:?}");
        assert!(states.contains(&QueueState::Duplicate), "{states:?}");
        assert!(states.contains(&QueueState::Missing), "{states:?}");
        #[cfg(unix)]
        assert!(states.contains(&QueueState::Symlink), "{states:?}");
        assert_eq!(app.queue.ready_count(), 2);
        assert!(app.status.contains("ready"), "{}", app.status);

        // Empty archive: a bare-EOCD ZIP opens with no entries.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("empty-archive")));
        assert_eq!(app.doc.display_name, "empty.zip");
        assert!(app.doc.entries.is_empty());
        assert_eq!(app.doc.file_count(), 0);
        assert!(!app.is_sample);
        assert!(app.selected.is_empty());
        assert!(app.status.contains("0 files"), "{}", app.status);

        // Drag-over: only the drop-target flag flips.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(apply_render_state(&mut app, Some("drag-over")));
        assert!(app.drag_over);
        assert!(app.is_sample);

        // Unknown names stay inert for the new states too.
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        assert!(!apply_render_state(&mut app, Some("queue-problem")));
        assert!(app.queue.items.is_empty());
        assert!(!app.drag_over);
    }

    #[test]
    fn archive_design_contrast_holds_in_all_themes() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            for accent in [AccentChoice::Coral, AccentChoice::Teal, AccentChoice::Navy] {
                let d = ArchiveDesign::derive(kind, accent, false, false);
                // Navy chrome/sidebar in every theme: white ink
                // reads (Glass alphas composited over canvas).
                let chrome = d.surface_chrome_bottom.blend_over(d.surface_canvas_bottom);
                assert!(
                    contrast_ratio(Color::WHITE, chrome) >= 4.5,
                    "{kind:?} chrome"
                );
                let sidebar = d.surface_sidebar.blend_over(d.surface_canvas_bottom);
                assert!(
                    contrast_ratio(Color::WHITE, sidebar) >= 4.5,
                    "{kind:?} sidebar"
                );
                assert!(
                    contrast_ratio(d.on_accent, d.accent_fill) >= 4.5,
                    "{kind:?} {accent:?} accent"
                );
                // Entry-table/dialog surface is opaque in every
                // theme (Glass rule) and carries ink/muted/teal.
                assert_eq!(d.surface_dialog.a, 255, "{kind:?} dialog opaque");
                assert!(
                    contrast_ratio(d.ink, d.surface_dialog) >= 7.0,
                    "{kind:?} ink"
                );
                assert!(
                    contrast_ratio(d.muted, d.surface_dialog) >= 4.5,
                    "{kind:?} muted"
                );
                assert!(
                    contrast_ratio(d.accent_ink, d.surface_dialog) >= 4.5,
                    "{kind:?} accent_ink"
                );
                // Resting pill/key surfaces carry ink (the
                // shared bridge key_op gap, repaired in theme).
                assert!(contrast_ratio(d.ink, d.surface_key) >= 4.5, "{kind:?} key");
                assert!(
                    contrast_ratio(d.ink, d.surface_key_op) >= 4.5,
                    "{kind:?} key_op"
                );
            }
        }
    }

    #[test]
    fn render_size_parse_is_strict() {
        assert_eq!(parse_render_size("1280x800"), Some((1280, 800)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("640x480"), Some((640, 480)));
        assert_eq!(parse_render_size("5120x2880"), Some((5120, 2880)));
        for bad in [
            "",
            "1280",
            "x800",
            "1280x",
            "1280X800",
            " 1280x800",
            "1280x800 ",
            "1280 x 800",
            "+1280x800",
            "-1280x800",
            "01280x800",
            "1280x0800",
            "639x800",
            "5121x800",
            "1280x479",
            "1280x2881",
            "1280x800x1",
            "99999999999x800",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad:?}");
        }
        // Physical framebuffer scales the logical render size.
        assert_eq!(render_dimensions_for((2560, 1440), 100), (2560, 1440, 1.0));
        assert_eq!(render_dimensions_for((1366, 768), 125), (1708, 960, 1.25));
    }

    #[test]
    fn toolbar_segments_and_panels_do_not_overlap() {
        let app = App::new(suite::theme_for(ThemeKind::Light));
        for (w, h) in [(1280.0f32, 800.0f32), (1366.0, 768.0), (2560.0, 1440.0)] {
            let mut rects: Vec<Rect> = buttons(w, &app).iter().map(|(_, r, _, _)| *r).collect();
            rects.extend(theme_segments(w, &app).iter().map(|(_, r, _)| *r));
            let (filter, sort_b, preview_b, edit_b, overwrite_b) = listing_controls(w);
            rects.extend([filter, sort_b, preview_b, edit_b, overwrite_b]);
            for (i, a) in rects.iter().enumerate() {
                assert!(
                    a.x() >= 0.0 && a.y() >= 0.0 && a.right() <= w && a.bottom() <= h,
                    "{w}x{h} rect {a:?}"
                );
                for b in &rects[i + 1..] {
                    let overlap = a.x() < b.right()
                        && b.x() < a.right()
                        && a.y() < b.bottom()
                        && b.y() < a.bottom();
                    assert!(!overlap, "{w}x{h} {a:?} vs {b:?}");
                }
            }
            // Command-pill group tracks enclose their buttons
            // and stay in-window without overlapping each other.
            let groups = command_group_rects(w, &app);
            assert_eq!(groups.len(), 2);
            for g in &groups {
                assert!(g.x() >= 0.0 && g.right() <= w, "{w}x{h} group {g:?}");
            }
            assert!(groups[0].right() <= groups[1].x(), "{w}x{h} groups");
            // Theme segments are ordered, adjacent, right-pinned.
            let segs: Vec<Rect> = (0..3).map(|i| theme_seg_rect(w, i)).collect();
            assert_eq!(segs[0].right(), segs[1].x());
            assert_eq!(segs[1].right(), segs[2].x());
            assert_eq!(segs[2].right(), w - 14.0);
            // Sidebar, table and floating status pill are
            // disjoint and in-window.
            let side = sidebar_rect(h);
            let table = table_rect(w, h);
            let pill = status_pill_rect(w, h);
            assert!(side.right() <= table.x(), "{w}x{h} side/table");
            assert!(side.bottom() <= pill.y(), "{w}x{h} side/pill");
            assert!(table.bottom() <= pill.y(), "{w}x{h} table/pill");
            assert!(pill.right() <= w && pill.bottom() <= h, "{w}x{h} pill");
        }
    }

    #[test]
    fn theme_segments_set_theme_via_registry_ids() {
        let mut app = App::new(suite::theme_for(ThemeKind::Light));
        app.activate("theme:dark");
        assert_eq!(app.theme.kind, ThemeKind::Dark);
        app.activate("theme:glass");
        assert_eq!(app.theme.kind, ThemeKind::Glass);
        app.activate("theme:light");
        assert_eq!(app.theme.kind, ThemeKind::Light);
        // Registry carries the three radio segments, selected
        // marking the current theme, and no cycle button.
        build_hits(&mut app, 1280.0, 800.0);
        for id in ["theme:light", "theme:dark", "theme:glass"] {
            assert!(
                app.hits.entries().any(|(_, hid, _)| hid == id),
                "missing {id}"
            );
        }
        assert!(!app.hits.entries().any(|(_, hid, _)| hid == "theme"));
        let selected: Vec<&str> = app
            .hits
            .entries()
            .filter(|(_, id, meta)| id.starts_with("theme:") && meta.selected)
            .map(|(_, id, _)| id)
            .collect();
        assert_eq!(selected, ["theme:light"]);
    }
}
