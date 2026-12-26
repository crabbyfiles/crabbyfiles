//! Crabby Installer GUI: Calamares-style installer prototype
//! plus the first-boot wizard, on the Crabby UI engine.
//!
//!   crabby-installer [--theme light|dark|glass]
//!                    [--step welcome|location|keyboard|partitions|
//!                            users|summary|install|finished]
//!                    [--render out.png]
//!   crabby-installer --first-boot [--fb-step welcome|locale|appearance|
//!                    defaults|privacy|updates|done] [--render out.png]
//!     CRABBY_INSTALLER_RENDER_SIZE=<w>x<h> sizes a --render,
//!     strict (junk/out-of-range exits 2); unset is 1280x820.
//!     Unified teal-glass UI (`crabby_suite_ui::app_palette`)
//!     with a command-pill header (Light/Dark/Glass segmented,
//!     hit ids `theme:light|dark|glass`, as before).
//!   crabby-installer --dry-run-plan [--json]
//!   crabby-installer --persistence-plan
//!   crabby-installer --persistence-status   (read-only status probe)
//!   crabby-installer --check-persistence [persistence.conf]
//!   crabby-installer --first-boot-plan
//!   crabby-installer --config-bundle
//!   crabby-installer --app-install --source PAYLOAD_DIR
//!                    [--dest DIR] [/VERYSILENT] [/TYPE=compact]
//!                    [/COMPONENTS=core,apps\\terminal]
//!                    [/TASKS=desktopicon,folderassoc] [/DRYRUN]
//!   crabby-installer --app-uninstall --dest DIR [/VERYSILENT]
//!                    [/FORCE] [/DRYRUN]
//!
//! The distro installer is a dry-run prototype: it never opens,
//! partitions, formats or writes a disk. --app-install is the
//! separate app-install engine (app_install module): it really
//! copies the suite payload into --dest with a rollback journal
//! and uninstall manifest; registry/.lnk writes are plan-only.
//! PAYLOAD_DIR is a staged flat payload: suite binaries plus
//! LICENSE, README.md and docs/ (as the Inno [Files] list).

use crabby_suite_ui::{app_palette, chrome};
use std::path::PathBuf;
use std::time::Duration;

use chrome::{Btn, HitMeta, Hits, Pal, PillTone, Text, CRAB};
use crabby_installer::firstboot::{
    config_home_from_env, FirstBootState, FirstBootStep, ThemeChoice, ACCENTS,
};
use crabby_installer::focus::{FocusControl, FocusKey, FocusKind, FocusModel, FocusOutcome};
use crabby_installer::helper_client::default_helper_path;
use crabby_installer::journal_placement::{
    canonical_journal_path, discover_journal_path, JournalPlacement, JOURNAL_ENV, STATE_DIR_ENV,
};
use crabby_installer::manifest::rendered_digest;
use crabby_installer::model::{
    derive_username, password_strength, InstallerState, PartitionMode, RootFs, Step, KEYBOARDS,
    LANGUAGES, TIMEZONES,
};
use crabby_installer::persistence::{
    check_conf, read_conf_file, status_from_reads, Encryption, PersistencePlan, TEMPLATE_CONF,
};
use crabby_installer::recovery_surface::{
    notice_lines, probe_recovery_path, probe_recovery_path_reprobed, RecoveryKind, RecoveryNotice,
};
use crabby_installer::wizard_run::{
    JobRowState, PassphraseEntry, PassphraseField, PkexecTransport, RunPhase, WizardRun,
};
use crabby_installer::{encode_png_argb, UpdateChannel};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key as PKey, Modifiers, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::ThemeKind;

#[derive(Clone, Copy, PartialEq)]
enum GuiMode {
    Installer,
    FirstBoot,
}

/// Unified teal-glass palette: the shared `app_palette`
/// tokens bridged into the chrome `Pal` the helpers take.
/// Installer carries no `SuiteA11y` (its own focus model),
/// so there is no high-contrast/reduced-transparency
/// override to preserve — the pre-overhaul surface likewise
/// resolved plain `chrome::palette(kind)`; this is exactly
/// `app_pal`'s no-override result, via the shared bridge.
/// Note the bridge's `surface1` is the sidebar token, so
/// content rows/panels below draw on `pal.card`, never
/// `surface1` (navy in Light).
fn installer_palette(kind: ThemeKind) -> Pal {
    Pal::from_app_palette(&app_palette(kind), &chrome::palette(kind))
}

/// Strict `CRABBY_INSTALLER_RENDER_SIZE` parse: exactly
/// `<digits>x<digits>`, no spaces/signs/leading zeros,
/// within sane window bounds. Anything else is refused,
/// never guessed (mirrors Clipboard/Backup/Archive).
fn parse_render_size(v: &str) -> Option<(u32, u32)> {
    let (w, h) = v.split_once('x')?;
    let parse = |t: &str| -> Option<u32> {
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if t.len() > 1 && t.starts_with('0') {
            return None;
        }
        t.parse().ok()
    };
    let (w, h) = (parse(w)?, parse(h)?);
    ((640..=5120).contains(&w) && (480..=2880).contains(&h)).then_some((w, h))
}

/// Command-pill header / floating-status geometry, shared
/// by draw and tests. The content column caps and centres
/// on very wide windows instead of stretching rows across
/// 2560px, and the sidebar narrows on small windows so the
/// content card keeps a usable width.
const HEADER_H: f32 = 56.0;
const STATUS_RESERVE: f32 = 38.0;

fn layout(w: f32, h: f32) -> (Rect, Rect) {
    let total_w = (w - 32.0).clamp(0.0, 1880.0);
    let x0 = (w - total_w) / 2.0;
    let side_w = if w < 1000.0 {
        (w * 0.30).clamp(168.0, 232.0)
    } else if w > 1800.0 {
        264.0
    } else {
        232.0
    }
    .min((total_w - 320.0).max(0.0));
    let y = HEADER_H + 14.0;
    let height = (h - y - STATUS_RESERVE).max(0.0);
    let side = Rect::new(x0, y, side_w, height);
    let card = Rect::new(
        side.right() + 14.0,
        y,
        (x0 + total_w - side.right() - 14.0).max(0.0),
        height,
    );
    (side, card)
}

/// Light/Dark/Glass segmented geometry: flush segments in
/// one pill track at the header's right edge. Pure in `w`
/// so tests exercise the real rects; segment width shrinks
/// on narrow windows so the track never leaves the header.
fn theme_segment_rects(w: f32) -> [Rect; 3] {
    let seg_w = if w < 900.0 { 52.0 } else { 62.0 };
    let track_w = seg_w * 3.0 + 6.0;
    let x = (w - 16.0 - track_w).max(0.0);
    let y = (HEADER_H - 36.0) / 2.0;
    [
        Rect::new(x + 3.0, y, seg_w, 36.0),
        Rect::new(x + 3.0 + seg_w, y, seg_w, 36.0),
        Rect::new(x + 3.0 + seg_w * 2.0, y, seg_w, 36.0),
    ]
}

struct App {
    kind: ThemeKind,
    mode: GuiMode,
    state: InstallerState,
    fb: FirstBootState,
    hits: Hits,
    hover: Point,
    status: String,
    /// Keyboard focus over the same action ids the renderer
    /// registers as click regions (focus.rs). Synced from the
    /// hit registry every frame, so mouse and keyboard cannot
    /// drift; text entry goes to its focused field.
    focus: FocusModel,
    /// (mode, step index) the focus model was last synced for;
    /// a change is a step change and resets entry focus.
    focus_step: Option<(GuiMode, usize)>,
    /// Programmatic focus request from an action (sealing a
    /// plan focuses the typed-confirmation field, a passphrase
    /// refusal focuses the passphrase field), applied at the
    /// next frame sync.
    pending_focus: Option<String>,
    /// Announce the focused control in the status line after
    /// the next sync (state in the announcement is then
    /// current), optionally prefixed with a step/result line.
    pending_announce: bool,
    announce_prefix: Option<String>,
    /// Focus ring is shown for keyboard modality only, so
    /// mouse users and screenshots see no ring until Tab.
    keyboard_modality: bool,
    /// Space activation also yields a Text(" ") event on
    /// X11/Wayland; swallow that one so it cannot leak into
    /// a field the activation just focused.
    suppress_space_text: bool,
    /// Sealed wizard run rendered by the Install step
    /// (wizard_run bridge); None until Summary seals a plan.
    wizard: Option<WizardRun>,
    /// Typed target-device confirmation for the sealed run.
    typed_device: String,
    /// LUKS passphrase entry for an encrypting plan. Held
    /// only here, masked when drawn, consumed by the execute
    /// dispatch, cleared on cancel/back/new run.
    passphrase: PassphraseEntry,
    /// Full manifest digest as displayed on Summary (the
    /// short form is rendered; this captures the exact plan
    /// the user reviewed). Sealing, confirmation and
    /// dispatch all refuse if the sealed run's digest is not
    /// this one, so approval can never be a tautology
    /// re-derived from the run itself. `None` until Summary
    /// has rendered a sealable plan (and for the demo run,
    /// which therefore cannot dispatch).
    summary_digest: Option<String>,
    /// Interrupted-install recovery notice probed at launch
    /// from the discovered install journal
    /// (`journal_placement`: explicit flag, then environment,
    /// then the canonical state-dir journal on GUI launch);
    /// `None` when none exists there. Informational only
    /// on the Welcome step: resume execution stays
    /// gate-refused, so the banner registers no hit regions.
    recovery: Option<RecoveryNotice>,
    /// True only for a screenshot render over labelled demo
    /// data. This is the sole context in which demo mutation
    /// (auto erase-acknowledgement, sealing+confirming the
    /// demo plan for the Install step) may happen: an
    /// interactive launch — probed or demo — and a probed
    /// render must never grant the acknowledgement or seal a
    /// plan the user did not review on Summary.
    demo_render: bool,
    /// Config home first-boot Finish applies into; `None`
    /// resolves XDG/HOME at finish time. Tests inject a
    /// fixture directory so Finish never writes a real home.
    fb_config_home: Option<PathBuf>,
    /// First-boot choices have been applied (settings written
    /// + done marker). Guards double-Finish re-applying and
    /// lets the Done step report honestly.
    fb_applied: bool,
}

/// Overwrite and clear the wizard state's password fields
/// once `WizardRun::prepare` has captured the password into
/// its redacted `Secret`: the plaintext must not linger in
/// `InstallerState` (cloned for rendering, Debug-redacted
/// but still resident) for the rest of the session. Going
/// back to Summary after sealing therefore requires
/// re-entering the password on the Users step — deliberate.
fn clear_captured_password(state: &mut InstallerState) {
    for field in [&mut state.user.password, &mut state.user.password_confirm] {
        // SAFETY: zero bytes are valid UTF-8 (NUL), so the
        // String invariant holds throughout; the field is
        // emptied before anything can observe it.
        let bytes = unsafe { field.as_mut_vec() };
        for b in bytes.iter_mut() {
            *b = 0;
        }
        std::hint::black_box(&*bytes);
        field.clear();
    }
}

/// MiB-precision size for partition display: sub-GiB
/// partitions (512 MiB ESP, 2 MiB bios_grub) must not floor
/// to "0 GiB"; whole GiB stays GiB, anything else is exact
/// MiB rather than a rounded GiB.
fn format_size_mib(size_mib: u64) -> String {
    if size_mib >= 1024 && size_mib % 1024 == 0 {
        format!("{} GiB", size_mib / 1024)
    } else {
        format!("{size_mib} MiB")
    }
}

impl App {
    fn new(kind: ThemeKind, mode: GuiMode, state: InstallerState) -> Self {
        Self {
            kind,
            mode,
            state,
            fb: FirstBootState::default(),
            hits: Hits::default(),
            hover: Point::new(-10.0, -10.0),
            status: "Prototype: helper-gated, no disk writes".into(),
            focus: FocusModel::new(),
            focus_step: None,
            pending_focus: None,
            pending_announce: false,
            announce_prefix: None,
            keyboard_modality: false,
            suppress_space_text: false,
            wizard: None,
            typed_device: String::new(),
            passphrase: PassphraseEntry::new(),
            summary_digest: None,
            recovery: None,
            demo_render: false,
            fb_config_home: None,
            fb_applied: false,
        }
    }

    /// Screenshot/demo path (`--step install`): seal the demo
    /// plan and bind its confirmation so the rendered Install
    /// step shows the Ready view. The helper is never invoked
    /// for a render; the status line labels it demo data.
    fn ensure_wizard_demo(&mut self) {
        if !self.demo_render {
            // Interactive/probed state: never auto-acknowledge
            // erase, never seal or confirm a plan from a step
            // jump. The Install step renders its no-sealed-plan
            // state instead.
            return;
        }
        if self.wizard.is_none() {
            self.state.erase_acknowledged = true;
            // Demo plan encrypts so the rendered Install step
            // shows the LUKS passphrase entry surface.
            self.state.encrypt_root = true;
            if let Ok(mut run) = WizardRun::prepare(&self.state) {
                clear_captured_password(&mut self.state);
                // Demo only: no Summary approval exists, so
                // summary_digest stays None and the dispatch
                // handler refuses validate/execute for this
                // run. The confirm below only binds the
                // rendered Ready view.
                let device = run.manifest().disk_device.clone();
                let digest = run.manifest().digest_hex.clone();
                self.typed_device = device.clone();
                let _ = run.confirm(&device, &digest);
                self.wizard = Some(run);
                self.status = "Demo data: sealed plan, helper not invoked".into();
            }
        }
    }

    fn click(&mut self, pt: Point) {
        // Topmost registered region wins, as Hits::hit does;
        // the metadata says whether it is disabled/refused.
        let found = self
            .hits
            .entries()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .find(|(r, _, _)| r.contains(pt))
            .map(|(_, id, meta)| (id.to_string(), meta.clone()));
        let Some((id, meta)) = found else {
            return;
        };
        self.keyboard_modality = false;
        if meta.disabled {
            // Clicking a refused/disabled target explains
            // itself in the status line and changes nothing.
            self.status = self.disabled_reason(&id, &meta.label);
            return;
        }
        // Focus follows the pointer, so a following Tab
        // continues from the clicked control.
        self.focus.focus(&id);
        self.activate(&id);
    }

    /// Why a disabled/refused control cannot be used, for the
    /// status line. Never contains a secret value.
    fn disabled_reason(&self, id: &str, label: &str) -> String {
        if let Some(v) = id.strip_prefix("disk:") {
            if let Some(disk) = v
                .parse::<usize>()
                .ok()
                .and_then(|i| self.state.disks.get(i))
            {
                if let Some(refusal) = &disk.refusal {
                    return format!("{} refused: {refusal}", disk.device);
                }
            }
        }
        match id {
            "nav:next" | "nav:install" => {
                let errors = self.state.step_errors(self.state.step);
                if errors.is_empty() {
                    format!("{label} is unavailable")
                } else {
                    errors.join("; ")
                }
            }
            "run:execute" => self.passphrase.status().message().to_string(),
            "fb:telemetry-locked" => "Telemetry is locked off; Crabby collects none".into(),
            _ => format!("{label} is unavailable"),
        }
    }

    /// Sync the focus model from this frame's registered hit
    /// regions. A step change resets entry focus (pending
    /// request, else first enabled content control); within a
    /// step, focus survives by id and moves deterministically
    /// if its control became disabled or disappeared.
    fn sync_focus(&mut self) {
        let step = match self.mode {
            GuiMode::Installer => self.state.step.index(),
            GuiMode::FirstBoot => self.fb.step.index(),
        };
        let key = (self.mode, step);
        let controls = focus_controls(&self.hits);
        if self.focus_step != Some(key) {
            let entry = self.pending_focus.take().or_else(|| {
                controls
                    .iter()
                    .find(|c| c.enabled && !c.id.starts_with("theme:"))
                    .map(|c| c.id.clone())
            });
            self.focus.reset(controls, entry.as_deref());
            self.focus_step = Some(key);
        } else {
            self.focus.sync(controls);
            if let Some(id) = self.pending_focus.take() {
                self.focus.focus(&id);
            }
        }
        if self.pending_announce {
            self.pending_announce = false;
            let prefix = self.announce_prefix.take();
            if let Some(announcement) = self.focus.announcement() {
                self.status = match prefix {
                    Some(p) if !p.is_empty() => format!("{p}. {announcement}"),
                    _ => announcement,
                };
            } else if let Some(p) = prefix {
                self.status = p;
            }
        }
    }

    /// Activate through the exact handler a click uses, then
    /// announce the result/focus after the next frame sync.
    fn activate_keyboard(&mut self, id: &str) {
        let before = self.status.clone();
        self.activate(id);
        self.pending_announce = true;
        self.announce_prefix = if self.status != before {
            Some(self.status.clone())
        } else {
            None
        };
    }

    fn focus_key(&mut self, key: FocusKey) {
        self.keyboard_modality = true;
        match self.focus.handle_key(key) {
            FocusOutcome::Focused(id) => {
                self.pending_announce = true;
                self.announce_prefix = None;
                // Native radio groups select on arrow/Home/End;
                // Tab alone only moves focus.
                let select = matches!(
                    key,
                    FocusKey::Up
                        | FocusKey::Down
                        | FocusKey::Left
                        | FocusKey::Right
                        | FocusKey::Home
                        | FocusKey::End
                ) && self
                    .focus
                    .focused()
                    .map(|c| c.kind == FocusKind::Radio)
                    .unwrap_or(false);
                if select {
                    let before = self.status.clone();
                    self.activate(&id);
                    if self.status != before {
                        self.announce_prefix = Some(self.status.clone());
                    }
                }
            }
            FocusOutcome::Activate(id) => self.activate_keyboard(&id),
            FocusOutcome::Unhandled => {}
        }
    }

    /// One key press. Tab/Shift+Tab cycle the step's enabled
    /// controls, arrows move within radio/list groups,
    /// Enter/Space activate the focused control through the
    /// click handler. In a text field, Space types (via the
    /// Text event) and Enter moves to the next control, so a
    /// secret field never submits. With no focus, Enter keeps
    /// its legacy meaning (advance) and Escape goes back.
    fn handle_key(&mut self, key: PKey, mods: Modifiers) {
        if mods.ctrl || mods.alt || mods.meta {
            return;
        }
        // The paired Text(" ") for a Space activation arrives
        // before the next key; if a platform never delivers
        // it, do not let the suppression swallow a later
        // genuine space typed into a field.
        if key != PKey::Space {
            self.suppress_space_text = false;
        }
        let in_text = self.focus.text_entry_id().is_some();
        match key {
            PKey::Tab => self.focus_key(if mods.shift {
                FocusKey::ShiftTab
            } else {
                FocusKey::Tab
            }),
            PKey::Up => self.focus_key(FocusKey::Up),
            PKey::Down => self.focus_key(FocusKey::Down),
            PKey::Left => self.focus_key(FocusKey::Left),
            PKey::Right => self.focus_key(FocusKey::Right),
            // No text-cursor model yet: Home/End in a field
            // are consumed, not a silent jump out of it
            // (mid-passphrase especially).
            PKey::Home if !in_text => self.focus_key(FocusKey::Home),
            PKey::End if !in_text => self.focus_key(FocusKey::End),
            PKey::Enter => {
                if in_text {
                    self.focus_key(FocusKey::Tab);
                } else {
                    match self.focus.handle_key(FocusKey::Enter) {
                        FocusOutcome::Activate(id) => {
                            self.keyboard_modality = true;
                            self.activate_keyboard(&id);
                        }
                        _ => match self.mode {
                            GuiMode::Installer => {
                                if self.state.step == Step::Summary {
                                    self.activate("nav:install");
                                } else {
                                    self.activate("nav:next");
                                }
                            }
                            GuiMode::FirstBoot => self.activate("fb:next"),
                        },
                    }
                }
            }
            PKey::Space => {
                if in_text {
                    // The paired Text(" ") event types the space.
                } else if let FocusOutcome::Activate(id) = self.focus.handle_key(FocusKey::Space) {
                    self.keyboard_modality = true;
                    self.suppress_space_text = true;
                    self.activate_keyboard(&id);
                }
            }
            PKey::Backspace => self.backspace(),
            PKey::Escape => match self.mode {
                GuiMode::Installer => self.activate("nav:back"),
                GuiMode::FirstBoot => self.activate("fb:back"),
            },
            _ => {}
        }
    }

    fn activate(&mut self, id: &str) {
        if let Some(t) = id.strip_prefix("theme:") {
            if let Some(k) = chrome::theme_from_str(t) {
                self.kind = k;
                // Keep the first-boot appearance choice in sync.
                self.fb.theme = match k {
                    ThemeKind::Light => ThemeChoice::Light,
                    ThemeKind::Dark => ThemeChoice::Dark,
                    ThemeKind::Glass => ThemeChoice::Glass,
                };
            }
            return;
        }
        match self.mode {
            GuiMode::Installer => self.activate_installer(id),
            GuiMode::FirstBoot => self.activate_firstboot(id),
        }
    }

    fn activate_installer(&mut self, id: &str) {
        // Install-step run actions first: they borrow the
        // wizard run, not the wizard state.
        match id {
            "nav:install" => {
                match WizardRun::prepare(&self.state) {
                    Ok(run) => {
                        // The sealed digest must be the one
                        // Summary displayed for approval. If
                        // choices changed after that render (or
                        // Summary never rendered a sealable
                        // plan), refuse and send the user back
                        // to review, never silently re-approve.
                        match &self.summary_digest {
                            Some(shown) if *shown == run.manifest().digest_hex => {}
                            Some(_) => {
                                self.status =
                                    "Plan changed after Summary showed its digest; review Summary again before installing"
                                        .into();
                                return;
                            }
                            None => {
                                self.status =
                                    "Review Summary so its plan digest is shown before installing"
                                        .into();
                                return;
                            }
                        }
                        self.wizard = Some(run);
                        // Prepare captured the password into
                        // the run's Secret; the state copy
                        // (and its confirm twin) is wiped. On
                        // the digest-mismatch refusals above
                        // the run is dropped and the state
                        // password stays for re-review.
                        clear_captured_password(&mut self.state);
                        self.typed_device.clear();
                        self.passphrase.clear();
                        self.pending_focus = Some("field:typed_device".into());
                        self.state.step = Step::Install;
                        self.status = "Plan sealed; confirm the target device".into();
                    }
                    Err(errors) => self.status = errors.join("; "),
                }
                return;
            }
            "run:confirm" => {
                if let Some(run) = &mut self.wizard {
                    // Approved digest is the one captured from
                    // the Summary display, not re-derived from
                    // the run (that would approve itself).
                    let Some(digest) = self.summary_digest.clone() else {
                        self.status =
                            "No Summary-approved digest; review Summary before confirming".into();
                        return;
                    };
                    match run.confirm(&self.typed_device.clone(), &digest) {
                        Ok(()) => {
                            // Land on the next thing the user
                            // must do: passphrase entry when the
                            // plan encrypts, else Validate.
                            self.pending_focus = Some(
                                if run.secret_required() {
                                    "field:luks_passphrase"
                                } else {
                                    "run:validate"
                                }
                                .into(),
                            );
                            self.status = "Confirmation bound to the sealed plan".into();
                        }
                        Err(refusals) => {
                            self.status = refusals
                                .iter()
                                .map(|r| r.message.clone())
                                .collect::<Vec<_>>()
                                .join("; ");
                        }
                    }
                }
                return;
            }
            "run:validate" | "run:execute" => {
                if let Some(run) = &mut self.wizard {
                    // Dispatch only the Summary-approved plan:
                    // a demo run or a digest that drifted from
                    // the displayed approval never reaches the
                    // helper.
                    if self.summary_digest.as_deref() != Some(run.manifest().digest_hex.as_str()) {
                        self.status =
                            "Sealed plan does not match the Summary-approved digest; review Summary again"
                                .into();
                        return;
                    }
                    // Encrypting plan: the entry must be ready
                    // before dispatch, so the one-shot run is
                    // never burned on a secret refusal. Taking
                    // the secret consumes and clears the entry;
                    // validate never touches it.
                    let secret = if id == "run:execute" && run.secret_required() {
                        match self.passphrase.take_secret() {
                            Ok(secret) => Some(secret),
                            Err(message) => {
                                self.status = message.into();
                                self.pending_focus = Some("field:luks_passphrase".into());
                                return;
                            }
                        }
                    } else {
                        None
                    };
                    let mut transport = PkexecTransport::new(default_helper_path());
                    let result = if id == "run:validate" {
                        run.run_validate(&mut transport)
                    } else {
                        run.run_execute(&mut transport, secret)
                    };
                    if id == "run:execute" {
                        self.passphrase.clear();
                    }
                    self.status = match result {
                        Ok(()) => format!("Helper phase: {}", run.phase().label()),
                        Err(e) => e,
                    };
                    if matches!(run.phase(), RunPhase::Finished { .. }) {
                        self.state.step = Step::Finished;
                    }
                }
                return;
            }
            "run:cancel" => {
                self.passphrase.clear();
                if let Some(run) = &mut self.wizard {
                    self.status = match run.cancel() {
                        crabby_installer::wizard_run::CancelOutcome::Cancelled => {
                            "Cancelled before dispatch; nothing written".into()
                        }
                        crabby_installer::wizard_run::CancelOutcome::NotCancellable => {
                            "Already dispatched or finished; cannot cancel".into()
                        }
                    };
                }
                return;
            }
            "run:back" => {
                self.wizard = None;
                self.summary_digest = None;
                self.typed_device.clear();
                self.passphrase.clear();
                self.state.step = Step::Summary;
                self.status = "Step: Summary".into();
                return;
            }
            _ => {}
        }
        let s = &mut self.state;
        if let Some(v) = id.strip_prefix("lang:") {
            s.language = v.parse().unwrap_or(0);
        } else if let Some(v) = id.strip_prefix("tz:") {
            s.timezone = v.parse().unwrap_or(0);
        } else if let Some(v) = id.strip_prefix("kb:") {
            s.keyboard = v.parse().unwrap_or(0);
        } else if let Some(v) = id.strip_prefix("disk:") {
            let idx = v.parse().unwrap_or(0);
            // Refused targets are listed with their reason and
            // cannot be selected — by mouse, keyboard, or a
            // direct activation.
            if let Some(refusal) = s
                .disks
                .get(idx)
                .and_then(|d| d.refusal.as_ref().map(|r| (d.device.clone(), r.clone())))
            {
                self.status = format!("{} refused: {}", refusal.0, refusal.1);
                return;
            }
            s.disk = idx;
            // Manual indices name partitions of the old disk;
            // every selection (and the home-format choice)
            // resets rather than pointing at a stale index.
            s.manual_root = None;
            s.manual_esp = None;
            s.manual_home = None;
            s.manual_swap = None;
            s.manual_bios_grub = None;
            s.manual_home_format = false;
        } else if let Some(v) = id.strip_prefix("mode:") {
            s.mode = match v {
                "alongside" => PartitionMode::Alongside,
                "manual" => PartitionMode::Manual,
                _ => PartitionMode::EraseDisk,
            };
        } else if let Some(v) = id.strip_prefix("manual-root:") {
            s.manual_root = v.parse().ok();
        } else if let Some(v) = id.strip_prefix("manual-esp:") {
            s.manual_esp = v.parse().ok();
        } else if let Some(v) = id.strip_prefix("manual-home:") {
            s.manual_home = v.parse().ok();
        } else if let Some(v) = id.strip_prefix("manual-swap:") {
            s.manual_swap = v.parse().ok();
        } else if let Some(v) = id.strip_prefix("manual-bios-grub:") {
            s.manual_bios_grub = v.parse().ok();
        } else if id.starts_with("field:") {
            self.focus.focus(id);
            self.pending_focus = Some(id.to_string());
            return;
        } else {
            match id {
                "fs:ext4" => s.root_fs = RootFs::Ext4,
                "fs:btrfs" => s.root_fs = RootFs::Btrfs,
                "toggle:encrypt" => s.encrypt_root = !s.encrypt_root,
                "toggle:manual-home-format" => s.manual_home_format = !s.manual_home_format,
                // Optional manual selections clear explicitly
                // (the role buttons are set-only radios, like
                // root/ESP).
                "manual-clear-home" => s.manual_home = None,
                "manual-clear-swap" => s.manual_swap = None,
                "toggle:home" => s.separate_home = !s.separate_home,
                "toggle:swap" => s.swap = !s.swap,
                "toggle:ack" => s.erase_acknowledged = !s.erase_acknowledged,
                "toggle:autologin" => s.user.autologin = !s.user.autologin,
                "toggle:admin" => s.user.admin = !s.user.admin,
                "alongside:-" => s.alongside_gib = s.alongside_gib.saturating_sub(8).max(8),
                "alongside:+" => s.alongside_gib = s.alongside_gib.saturating_add(8).min(400),
                "toggle:persist" => {
                    s.persistence = if s.persistence.is_some() {
                        None
                    } else {
                        Some(PersistencePlan {
                            device: "/dev/sda".into(),
                            size_gib: 16,
                            ..Default::default()
                        })
                    };
                }
                "persist-enc" => {
                    if let Some(p) = &mut s.persistence {
                        p.encryption = match p.encryption {
                            Encryption::Luks => Encryption::None,
                            Encryption::None => Encryption::Luks,
                        };
                    }
                }
                "persist:-" => {
                    if let Some(p) = &mut s.persistence {
                        p.size_gib = p.size_gib.saturating_sub(4).max(4);
                    }
                }
                "persist:+" => {
                    if let Some(p) = &mut s.persistence {
                        p.size_gib = p.size_gib.saturating_add(4).min(128);
                    }
                }
                "nav:back" => {
                    if s.back() {
                        self.status = format!("Step: {}", s.step.title());
                    }
                }
                "nav:next" => match s.advance() {
                    Ok(()) => {
                        self.status = format!("Step: {}", s.step.title());
                    }
                    Err(errors) => {
                        self.status = errors.join("; ");
                    }
                },
                "nav:restart" => {
                    self.status = "Prototype: restart is not performed".into();
                }
                "nav:explore" => {
                    self.status = "Prototype: staying in the live session".into();
                }
                _ => {}
            }
        }
    }

    fn activate_firstboot(&mut self, id: &str) {
        match id {
            "fb:back" => {
                if self.fb.back() {
                    self.status = format!("First-boot: {}", self.fb.step.title());
                }
            }
            "fb:next" => {
                self.fb.advance();
                self.status = format!("First-boot: {}", self.fb.step.title());
            }
            "fb:finish" => {
                if self.fb_applied {
                    self.status = "Choices already applied".into();
                    return;
                }
                // Finish really applies: merge settings.toml,
                // then the done marker (firstboot::apply).
                // Failure surfaces the error and keeps the
                // wizard open on Done with Finish available to
                // retry — no marker, choices not discarded.
                let config_home = match &self.fb_config_home {
                    Some(dir) => Ok(dir.clone()),
                    None => config_home_from_env(),
                };
                match config_home.and_then(|dir| self.fb.apply(&dir)) {
                    Ok(report) => {
                        self.fb_applied = true;
                        self.fb.step = FirstBootStep::Done;
                        self.status = format!(
                            "Choices applied: {} written, done marker set",
                            report.settings_path.display()
                        );
                    }
                    Err(e) => {
                        self.status = format!("Could not apply choices: {e}");
                    }
                }
            }
            "fb:browser" => self.fb.browser_default = !self.fb.browser_default,
            "fb:mail" => self.fb.mail_default = !self.fb.mail_default,
            "fb:open-files" => self.fb.open_files_on_finish = !self.fb.open_files_on_finish,
            "fb:recent" => self.fb.recent_files = !self.fb.recent_files,
            "fb:clipboard" => self.fb.clipboard_history = !self.fb.clipboard_history,
            "fb:agent" => self.fb.agent_access = !self.fb.agent_access,
            "fb:locale-language" => self.fb.cycle_locale("language"),
            "fb:locale-keyboard" => self.fb.cycle_locale("keyboard"),
            "fb:locale-timezone" => self.fb.cycle_locale("timezone"),
            "fb:updates-stable" => self.fb.updates = UpdateChannel::Stable,
            "fb:updates-manual" => self.fb.updates = UpdateChannel::Manual,
            _ => {
                if let Some(v) = id.strip_prefix("fb:theme:") {
                    let (theme, kind) = match v {
                        "dark" => (ThemeChoice::Dark, ThemeKind::Dark),
                        "glass" => (ThemeChoice::Glass, ThemeKind::Glass),
                        _ => (ThemeChoice::Light, ThemeKind::Light),
                    };
                    self.fb.theme = theme;
                    self.kind = kind;
                } else if let Some(v) = id.strip_prefix("fb:accent:") {
                    self.fb.accent = v.parse().unwrap_or(0);
                }
            }
        }
    }

    /// The text-entry field name typing goes to
    /// (`full_name`, `luks_passphrase`, ...), from the
    /// keyboard focus model. Typing with a button/radio/toggle
    /// focused goes nowhere.
    fn focused_field(&self) -> Option<String> {
        self.focus
            .text_entry_id()
            .and_then(|id| id.strip_prefix("field:"))
            .map(|s| s.to_string())
    }

    fn text_input(&mut self, s: &str) {
        if self.suppress_space_text {
            self.suppress_space_text = false;
            if s == " " {
                return;
            }
        }
        let Some(focus) = self.focused_field() else {
            return;
        };
        if focus == "typed_device" {
            for c in s.chars() {
                if !c.is_control() && !c.is_whitespace() && self.typed_device.len() < 64 {
                    self.typed_device.push(c);
                }
            }
            return;
        }
        if focus == "luks_passphrase" || focus == "luks_confirm" {
            let field = if focus == "luks_passphrase" {
                PassphraseField::Passphrase
            } else {
                PassphraseField::Confirm
            };
            for c in s.chars() {
                self.passphrase.push_char(field, c);
            }
            return;
        }
        let st = &mut self.state;
        let field = match focus.as_str() {
            "full_name" => &mut st.user.full_name,
            "username" => &mut st.user.username,
            "hostname" => &mut st.user.hostname,
            "password" => &mut st.user.password,
            "password_confirm" => &mut st.user.password_confirm,
            "kb_test" => &mut st.keyboard_test,
            _ => return,
        };
        for c in s.chars() {
            if !c.is_control() && field.len() < 64 {
                field.push(c);
            }
        }
        if focus == "full_name" {
            // Keep the login name derived until edited directly is
            // out of scope; derive while it still matches the old
            // derivation is complex, so always re-derive here and
            // let the user edit username afterwards.
            st.user.username = derive_username(&st.user.full_name.clone());
        }
    }

    fn backspace(&mut self) {
        let Some(focus) = self.focused_field() else {
            return;
        };
        if focus == "typed_device" {
            self.typed_device.pop();
            return;
        }
        if focus == "luks_passphrase" || focus == "luks_confirm" {
            let field = if focus == "luks_passphrase" {
                PassphraseField::Passphrase
            } else {
                PassphraseField::Confirm
            };
            self.passphrase.backspace(field);
            return;
        }
        let st = &mut self.state;
        let field = match focus.as_str() {
            "full_name" => &mut st.user.full_name,
            "username" => &mut st.user.username,
            "hostname" => &mut st.user.hostname,
            "password" => &mut st.user.password,
            "password_confirm" => &mut st.user.password_confirm,
            "kb_test" => &mut st.keyboard_test,
            _ => return,
        };
        field.pop();
    }

    fn tick(&mut self) {
        // No simulated progress: the Install step renders the
        // wizard run's real phase. A helper Finished verdict
        // (sandbox/executed) advances to the Finished step.
        if self.mode == GuiMode::Installer && self.state.step == Step::Install {
            if let Some(run) = &self.wizard {
                if matches!(run.phase(), RunPhase::Finished { .. }) {
                    self.state.step = Step::Finished;
                    self.status = "Helper finished; see verdict".into();
                }
            }
        }
    }
}

// ---------- drawing helpers ----------

/// Secret-entry field ids: announced by label only, never by
/// value or length.
fn is_secret_field_id(id: &str) -> bool {
    matches!(
        id,
        "field:password"
            | "field:password_confirm"
            | "field:luks_passphrase"
            | "field:luks_confirm"
    )
}

/// The focus order for this frame, derived from the exact
/// hit regions the renderer just registered (same ids, same
/// order, same disabled state) so keyboard and mouse cannot
/// drift. Labels/roles/groups come from the semantic
/// metadata each control registered with.
fn focus_controls(hits: &Hits) -> Vec<FocusControl> {
    hits.entries()
        .map(|(_, id, meta)| {
            let kind = match meta.role {
                ui::Role::RadioButton => FocusKind::Radio,
                ui::Role::CheckBox | ui::Role::ToggleButton => FocusKind::Toggle,
                ui::Role::TextField if is_secret_field_id(id) => FocusKind::SecretField,
                ui::Role::TextField => FocusKind::TextField,
                _ => FocusKind::Button,
            };
            let mut control = FocusControl::new(id, meta.label.clone(), kind)
                .enabled(!meta.disabled)
                .checked(meta.checked || meta.selected);
            if let Some(group) = &meta.group {
                control = control.group(group.clone());
            }
            control
        })
        .collect()
}

/// Double teal ring around the keyboard-focused control:
/// distinct from the orange selected border in Light, Dark
/// and Glass (palette `info`), drawn outside the control so
/// layout never shifts.
fn draw_focus_ring(app: &App, p: &mut Painter, pal: &Pal) {
    let Some(id) = app.focus.focused_id() else {
        return;
    };
    let Some((r, _, _)) = app.hits.entries().find(|(_, hid, _)| *hid == id) else {
        return;
    };
    // Focus syncs after the content draw, so the entry text
    // field's border is (re)drawn here to be right on the
    // first frame of a step, whatever the modality.
    if app
        .focus
        .focused()
        .map(|c| c.kind.is_text_entry())
        .unwrap_or(false)
    {
        p.border(r, 10.0, 1.8, CRAB);
    }
    if !app.keyboard_modality {
        return;
    }
    let outer = Rect::new(r.x() - 3.0, r.y() - 3.0, r.width() + 6.0, r.height() + 6.0);
    p.border(outer, 12.0, 2.4, pal.info);
    let halo = Rect::new(
        r.x() - 6.0,
        r.y() - 6.0,
        r.width() + 12.0,
        r.height() + 12.0,
    );
    p.border(halo, 14.0, 1.2, pal.info.with_alpha(110));
}

#[allow(clippy::too_many_arguments)]
fn row(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    detail: &str,
    selected: bool,
    pal: &Pal,
    hover: Point,
    hits: &mut Hits,
    id: &str,
    group: &str,
    role: ui::Role,
    disabled: bool,
) {
    let fill = if selected && !disabled {
        pal.card_sel
    } else if !disabled && r.contains(hover) {
        pal.chip
    } else {
        pal.card
    };
    p.rounded_rect(r, 10.0, fill);
    p.border(
        r,
        10.0,
        if selected && !disabled { 1.6 } else { 1.0 },
        if selected && !disabled {
            pal.info
        } else {
            pal.border
        },
    );
    // Radio dot.
    let c = Point::new(r.x() + 20.0, r.center().y);
    p.circle_border(
        c,
        8.0,
        1.6,
        if selected && !disabled {
            pal.info
        } else {
            pal.faint
        },
    );
    if selected {
        p.circle(c, 4.0, if disabled { pal.faint } else { pal.info });
    }
    let detail_w = (r.width() * 0.38).min(170.0);
    text.draw_bold(
        p,
        &text.fit(label, 13.5, (r.width() - 64.0 - detail_w).max(0.0)),
        r.x() + 40.0,
        r.center().y + 5.0,
        13.5,
        if disabled { pal.faint } else { pal.ink },
    );
    if !detail.is_empty() {
        text.draw_right(
            p,
            &text.fit(detail, 12.0, detail_w),
            r.right() - 14.0,
            r.center().y + 4.0,
            12.0,
            if disabled { pal.faint } else { pal.muted },
            false,
        );
    }
    let meta_label = if detail.is_empty() {
        label.to_string()
    } else {
        format!("{label} ({detail})")
    };
    let mut meta = HitMeta::button(meta_label)
        .role(role)
        .selected(selected)
        .checked(selected)
        .disabled(disabled);
    if !group.is_empty() {
        meta = meta.group(group);
    }
    hits.push_semantic(r, id.to_string(), meta);
}

#[allow(clippy::too_many_arguments)]
fn toggle(
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    label: &str,
    on: bool,
    pal: &Pal,
    hits: &mut Hits,
    id: &str,
    disabled: bool,
) -> f32 {
    let w = text.width(label, 12.5) + 58.0;
    let r = Rect::new(x, y, w, 36.0);
    p.rounded_rect(
        r,
        10.0,
        if on && !disabled {
            pal.card_sel
        } else {
            pal.card
        },
    );
    p.border(
        r,
        10.0,
        1.0,
        if on && !disabled { CRAB } else { pal.border },
    );
    // Switch pill.
    let pill = Rect::new(x + 10.0, y + 9.0, 34.0, 18.0);
    p.rounded_rect(pill, 9.0, if on && !disabled { CRAB } else { pal.chip });
    p.circle(
        Point::new(
            if on {
                pill.right() - 9.0
            } else {
                pill.x() + 9.0
            },
            pill.center().y,
        ),
        7.0,
        Color::WHITE,
    );
    text.draw(
        p,
        label,
        x + 52.0,
        y + 23.0,
        12.5,
        if disabled { pal.faint } else { pal.ink },
    );
    hits.push_semantic(
        r,
        id.to_string(),
        HitMeta::button(label)
            .role(ui::Role::CheckBox)
            .checked(on)
            .disabled(disabled),
    );
    w
}

#[allow(clippy::too_many_arguments)]
fn field(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    value: &str,
    masked: bool,
    focused: bool,
    pal: &Pal,
    hits: &mut Hits,
    id: &str,
) {
    text.draw(p, label, r.x(), r.y() - 6.0, 12.0, pal.muted);
    p.rounded_rect(r, 10.0, pal.field);
    p.border(
        r,
        10.0,
        if focused { 1.8 } else { 1.0 },
        if focused { CRAB } else { pal.border },
    );
    let shown = if masked {
        "•".repeat(value.chars().count())
    } else {
        value.to_string()
    };
    let shown = if shown.is_empty() {
        "Click or Tab here and type".to_string()
    } else {
        shown
    };
    text.draw(
        p,
        &text.fit(&shown, 14.0, r.width() - 24.0),
        r.x() + 12.0,
        r.center().y + 5.0,
        14.0,
        if value.is_empty() { pal.faint } else { pal.ink },
    );
    hits.push_semantic(
        r,
        format!("field:{id}"),
        HitMeta::button(label).role(ui::Role::TextField),
    );
}

#[allow(clippy::too_many_arguments)]
fn sidebar(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    r: Rect,
    pal: &Pal,
    titles: &[&str],
    current: usize,
    heading: &str,
    sub: &str,
) {
    if app.kind == ThemeKind::Glass {
        p.shadow(
            r,
            16.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(60),
        );
        p.glass_panel(r, 16.0, pal.sidebar, 7.0);
    } else {
        p.rounded_rect_gradient(r, 16.0, pal.sidebar_top, pal.sidebar_bottom);
    }
    p.border(r, 16.0, 1.0, Color::WHITE.with_alpha(40));
    chrome::crab_mark(p, Point::new(r.x() + 44.0, r.y() + 44.0), 20.0, CRAB);
    text.draw_bold(
        p,
        &text.fit(heading, 16.0, (r.width() - 92.0).max(0.0)),
        r.x() + 78.0,
        r.y() + 40.0,
        16.0,
        pal.on_chrome,
    );
    text.draw(
        p,
        &text.fit(sub, 11.5, (r.width() - 92.0).max(0.0)),
        r.x() + 78.0,
        r.y() + 60.0,
        11.5,
        pal.on_chrome_muted,
    );
    // Step rows tighten on short windows so the last step
    // and the prototype note never overlap.
    let pitch = ((r.height() - 96.0 - 84.0) / titles.len().max(1) as f32).clamp(34.0, 48.0);
    let mut y = r.y() + 96.0;
    for (i, title) in titles.iter().enumerate() {
        let row_r = Rect::new(r.x() + 14.0, y, r.width() - 28.0, pitch - 6.0);
        if i == current {
            p.rounded_rect(row_r, 10.0, pal.selected);
            p.fill_rect(Rect::new(row_r.x(), row_r.y() + 8.0, 4.0, 26.0), pal.info);
        }
        let c = Point::new(row_r.x() + 24.0, row_r.center().y);
        if i < current {
            p.circle(c, 11.0, CRAB);
            // Check mark.
            p.line(
                Point::new(c.x - 5.0, c.y),
                Point::new(c.x - 1.5, c.y + 4.0),
                2.2,
                Color::WHITE,
            );
            p.line(
                Point::new(c.x - 1.5, c.y + 4.0),
                Point::new(c.x + 5.5, c.y - 4.5),
                2.2,
                Color::WHITE,
            );
        } else {
            p.circle_border(
                c,
                11.0,
                1.6,
                if i == current {
                    CRAB
                } else {
                    pal.on_chrome_muted
                },
            );
            text.draw_center(
                p,
                &format!("{}", i + 1),
                c.x,
                c.y + 4.0,
                11.0,
                if i == current {
                    pal.on_chrome
                } else {
                    pal.on_chrome_muted
                },
                true,
            );
        }
        text.draw(
            p,
            &text.fit(title, 13.5, (row_r.width() - 60.0).max(0.0)),
            row_r.x() + 48.0,
            row_r.center().y + 5.0,
            13.5,
            if i == current {
                pal.on_chrome
            } else {
                pal.on_chrome_muted
            },
        );
        y += pitch;
    }
    let note = "Prototype build.\nDry-run only:\nno disk writes.";
    if y > r.bottom() - 84.0 {
        return;
    }
    for (i, line) in note.lines().enumerate() {
        text.draw(
            p,
            line,
            r.x() + 22.0,
            r.bottom() - 74.0 + i as f32 * 17.0,
            11.5,
            pal.on_chrome_muted,
        );
    }
}

fn content_card(p: &mut Painter, r: Rect, pal: &Pal, glass: bool) {
    // Glass rule: reading surface stays opaque (pal.paper is
    // the bridged content token, composited solid).
    if glass {
        p.shadow(
            r,
            16.0,
            Point::new(0.0, 4.0),
            14.0,
            Color::BLACK.with_alpha(60),
        );
    }
    p.rounded_rect(r, 16.0, pal.paper);
    p.border(r, 16.0, 1.0, pal.border);
}

/// Command-pill header: teal-glass chrome band in every
/// theme, small crab logo tile, title/subtitle, and the
/// Light/Dark/Glass segmented track. Hit ids, roles, names
/// and Tab order are the pre-overhaul titlebar's
/// (`theme:light|dark|glass`, radio group "Theme"), and
/// activation still syncs the first-boot ThemeChoice.
fn draw_header(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    title: &str,
    subtitle: &str,
    pal: &Pal,
) {
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, w, HEADER_H),
        0.0,
        pal.chrome,
        pal.chrome_bottom,
    );
    p.fill_rect(
        Rect::new(0.0, HEADER_H - 1.0, w, 1.0),
        pal.info.with_alpha(90),
    );
    let tile = Rect::new(16.0, (HEADER_H - 34.0) / 2.0, 34.0, 34.0);
    p.rounded_rect(tile, 9.0, pal.accent);
    chrome::crab_mark(
        p,
        Point::new(tile.center().x, tile.center().y + 1.0),
        9.5,
        Color::WHITE,
    );
    let segs = theme_segment_rects(w);
    let title_x = tile.right() + 12.0;
    let title_max = (segs[0].x() - title_x - 18.0).max(0.0);
    text.draw_bold(
        p,
        &text.fit(title, 17.0, title_max),
        title_x,
        HEADER_H / 2.0 - 3.0,
        17.0,
        pal.on_chrome,
    );
    text.draw(
        p,
        &text.fit(subtitle, 11.5, title_max),
        title_x,
        HEADER_H / 2.0 + 14.0,
        11.5,
        pal.on_chrome_muted,
    );
    let track = Rect::new(
        segs[0].x() - 3.0,
        segs[0].y() - 3.0,
        segs[2].right() - segs[0].x() + 6.0,
        segs[0].height() + 6.0,
    );
    p.rounded_rect(track, track.height() / 2.0, Color::WHITE.with_alpha(10));
    p.border(
        track,
        track.height() / 2.0,
        1.0,
        Color::WHITE.with_alpha(28),
    );
    for (r, (label, kind)) in segs.iter().zip([
        ("Light", ThemeKind::Light),
        ("Dark", ThemeKind::Dark),
        ("Glass", ThemeKind::Glass),
    ]) {
        let active = app.kind == kind;
        if active {
            p.rounded_rect(*r, r.height() / 2.0, pal.accent);
        } else if r.contains(app.hover) {
            p.rounded_rect(*r, r.height() / 2.0, Color::WHITE.with_alpha(30));
        }
        text.draw_center(
            p,
            label,
            r.center().x,
            r.center().y + 4.5,
            12.5,
            if active {
                pal.on_accent
            } else {
                pal.on_chrome_muted
            },
            active,
        );
        app.hits.push_semantic(
            *r,
            format!("theme:{}", label.to_ascii_lowercase()),
            HitMeta::button(format!("{label} theme"))
                .role(ui::Role::RadioButton)
                .selected(active)
                .checked(active)
                .group("Theme"),
        );
    }
}

/// Floating status pill over the background at the bottom:
/// teal dot + status left, prototype note right, both
/// fitted inside the pill. No hit regions (as the old
/// status bar), so focus order is unchanged.
fn draw_status_pill(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, pal: &Pal) {
    let right = "Crabby Linux prototype · based on Debian";
    let size = 12.0;
    let pill_w = (text.width(&app.status, size) + text.width(right, size) + 84.0)
        .min((w - 32.0).max(0.0))
        .max(320.0_f32.min((w - 16.0).max(0.0)));
    let pill_h = 30.0;
    let pill = Rect::new((w - pill_w) / 2.0, h - pill_h - 6.0, pill_w, pill_h);
    p.shadow(pill, pill_h / 2.0, Point::new(0.0, 3.0), 10.0, pal.shadow);
    // Opaque chrome fill: the pill floats over content-free
    // background but status text must stay readable in Glass.
    p.rounded_rect(
        pill,
        pill_h / 2.0,
        pal.chrome_bottom.blend_over(pal.bg_bottom.with_alpha(255)),
    );
    p.border(pill, pill_h / 2.0, 1.0, pal.info.with_alpha(80));
    p.circle(Point::new(pill.x() + 18.0, pill.center().y), 3.5, pal.info);
    let baseline = pill.center().y + 4.0;
    let right_fit = text.fit(right, size, (pill_w - 240.0).max(0.0));
    let right_w = text.width(&right_fit, size);
    let left_fit = text.fit(&app.status, size, (pill_w - right_w - 76.0).max(0.0));
    text.draw(p, &left_fit, pill.x() + 30.0, baseline, size, pal.on_chrome);
    text.draw_right(
        p,
        &right_fit,
        pill.right() - 18.0,
        baseline,
        size,
        pal.on_chrome_muted,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn footer(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    card: Rect,
    pal: &Pal,
    back: Option<&str>,
    next_label: &str,
    next_id: &str,
    next_enabled: bool,
) {
    let y = card.bottom() - 66.0;
    p.line(
        Point::new(card.x() + 28.0, y - 14.0),
        Point::new(card.right() - 28.0, y - 14.0),
        1.0,
        pal.border,
    );
    if let Some(back_id) = back {
        let r = Rect::new(card.x() + 28.0, y, 130.0, 44.0);
        chrome::button(
            text,
            p,
            r,
            "Back",
            Btn::Normal,
            pal,
            r.contains(app.hover),
            14.0,
        );
        app.hits
            .push_semantic(r, back_id.to_string(), HitMeta::button("Back"));
    }
    let r = Rect::new(card.right() - 28.0 - 190.0, y, 190.0, 44.0);
    chrome::button(
        text,
        p,
        r,
        next_label,
        if next_enabled {
            Btn::Accent
        } else {
            Btn::Disabled
        },
        pal,
        r.contains(app.hover),
        14.0,
    );
    app.hits.push_semantic(
        r,
        next_id.to_string(),
        HitMeta::button(next_label).disabled(!next_enabled),
    );
}

fn draw(app: &mut App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let pal = installer_palette(app.kind);
    let glass = app.kind == ThemeKind::Glass;
    app.hits.clear();
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    // Teal-glass background: AppPalette gradient, with teal/
    // crab glows under the translucent Glass surfaces.
    p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, pal.bg_top, pal.bg_bottom);
    if glass {
        p.circle(
            Point::new(w * 0.86, h * 0.10),
            190.0,
            pal.info.with_alpha(16),
        );
        p.circle(Point::new(w * 0.06, h * 0.94), 150.0, CRAB.with_alpha(12));
    }
    let (title, subtitle) = match app.mode {
        GuiMode::Installer => (
            "Install Crabby Linux",
            "Calamares-style installer prototype (dry-run, demo data)",
        ),
        GuiMode::FirstBoot => (
            "Welcome to Crabby Linux",
            "First-boot setup (runs once per home)",
        ),
    };
    draw_header(app, text, &mut p, w, title, subtitle, &pal);
    let (side, card) = layout(w, h);
    match app.mode {
        GuiMode::Installer => draw_installer(app, text, &mut p, side, card, &pal, glass),
        GuiMode::FirstBoot => draw_firstboot(app, text, &mut p, side, card, &pal, glass),
    }
    app.sync_focus();
    draw_focus_ring(app, &mut p, &pal);
    draw_status_pill(app, text, &mut p, w, h, &pal);
}

fn draw_installer(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    side: Rect,
    card: Rect,
    pal: &Pal,
    glass: bool,
) {
    let titles: Vec<&str> = Step::ALL.iter().map(|s| s.title()).collect();
    sidebar(
        app,
        text,
        p,
        side,
        pal,
        &titles,
        app.state.step.index(),
        "Crabby Linux",
        "Installer prototype",
    );
    content_card(p, card, pal, glass);
    let x = card.x() + 28.0;
    let cw = card.width() - 56.0;
    let mut y = card.y() + 30.0;
    text.draw_bold(p, app.state.step.title(), x, y + 8.0, 22.0, pal.ink);
    let _ = chrome::status_pill(
        text,
        p,
        "PROTOTYPE - DRY RUN",
        card.right() - 28.0 - text.width("PROTOTYPE - DRY RUN", 11.0) - 30.0,
        y - 12.0,
        pal,
        PillTone::Accent,
    );
    y += 34.0;

    match app.state.step {
        Step::Welcome => {
            text.draw(
                p,
                "Choose your language. Nothing is installed yet; this prototype only plans.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 26.0;
            // Narrow card: language list takes the full width
            // and the requirements column is dropped rather
            // than clipped (it returns at normal widths).
            let show_reqs = cw >= 700.0;
            let col_w = if show_reqs { (cw - 24.0) * 0.52 } else { cw };
            // Recovery banner above the language list when a
            // journal was probed at launch. Informational
            // only (no hit regions): resume execution stays
            // gate-refused. Language rows shift down by the
            // banner height; the requirements column keeps
            // its place beside it.
            let mut rows_y = y;
            if let Some(notice) = &app.recovery {
                let tone = match notice.kind {
                    RecoveryKind::ManualIntervention
                    | RecoveryKind::IdentityMismatch
                    | RecoveryKind::CorruptRefused => pal.warn,
                    RecoveryKind::Completed => pal.good,
                    RecoveryKind::ResumeAvailable | RecoveryKind::NotStarted => pal.accent,
                };
                let inner_w = col_w - 32.0;
                let mut lines: Vec<String> = notice
                    .lines
                    .iter()
                    .flat_map(|line| text.wrap(line, 12.0, inner_w, 4))
                    .collect();
                if lines.len() > 3 {
                    // Mark the cut instead of ending mid-thought.
                    lines.truncate(3);
                    lines[2] = text.fit(&format!("{} …", lines[2]), 12.0, inner_w);
                }
                let banner_h = 58.0 + lines.len() as f32 * 15.0;
                let banner = Rect::new(x, y, col_w, banner_h);
                p.rounded_rect(banner, 12.0, pal.card);
                p.border(banner, 12.0, 1.5, tone);
                text.draw_bold(
                    p,
                    &text.fit(&notice.headline, 14.0, inner_w),
                    x + 16.0,
                    y + 22.0,
                    14.0,
                    tone,
                );
                for (i, line) in lines.iter().enumerate() {
                    text.draw(
                        p,
                        line,
                        x + 16.0,
                        y + 40.0 + i as f32 * 15.0,
                        12.0,
                        pal.muted,
                    );
                }
                let actions = format!(
                    "Resume: {} · Start over: {} · execution gate-refused",
                    if notice.resume_enabled {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    if notice.start_over_enabled {
                        "enabled"
                    } else {
                        "disabled"
                    },
                );
                text.draw(
                    p,
                    &text.fit(&actions, 12.0, inner_w),
                    x + 16.0,
                    y + 46.0 + lines.len() as f32 * 15.0,
                    12.0,
                    pal.ink,
                );
                rows_y = y + banner_h + 12.0;
            }
            // Rows tighten on short cards so the last language
            // never slides under the footer.
            let pitch =
                ((card.bottom() - 92.0 - rows_y) / LANGUAGES.len() as f32).clamp(32.0, 46.0);
            for (i, (label, code)) in LANGUAGES.iter().enumerate() {
                let r = Rect::new(x, rows_y + i as f32 * pitch, col_w, pitch - 6.0);
                row(
                    text,
                    p,
                    r,
                    label,
                    code,
                    app.state.language == i,
                    pal,
                    app.hover,
                    &mut app.hits,
                    &format!("lang:{i}"),
                    "Language",
                    ui::Role::RadioButton,
                    false,
                );
            }
            let rx = x + col_w + 24.0;
            if show_reqs {
                chrome::heading(
                    text,
                    p,
                    &format!("This computer ({})", app.state.data_source),
                    rx,
                    y + 14.0,
                    pal,
                );
                let mut cy = y + 34.0;
                for (label, ok, detail) in app.state.requirements.checks() {
                    let c = Point::new(rx + 10.0, cy + 8.0);
                    p.circle(c, 9.0, if ok { pal.good } else { pal.warn });
                    if ok {
                        p.line(
                            Point::new(c.x - 4.0, c.y),
                            Point::new(c.x - 1.0, c.y + 3.5),
                            2.0,
                            Color::WHITE,
                        );
                        p.line(
                            Point::new(c.x - 1.0, c.y + 3.5),
                            Point::new(c.x + 4.5, c.y - 3.5),
                            2.0,
                            Color::WHITE,
                        );
                    } else {
                        text.draw_center(p, "!", c.x, c.y + 4.0, 11.0, Color::WHITE, true);
                    }
                    text.draw_bold(p, &label, rx + 28.0, cy + 12.0, 13.0, pal.ink);
                    for (i, line) in text
                        .wrap(&detail, 12.0, cw - col_w - 60.0, 2)
                        .iter()
                        .enumerate()
                    {
                        text.draw(
                            p,
                            line,
                            rx + 28.0,
                            cy + 30.0 + i as f32 * 16.0,
                            12.0,
                            pal.muted,
                        );
                    }
                    cy += 62.0;
                }
                for note in app.state.probe_notes.iter().take(3) {
                    for line in text.wrap(note, 11.0, cw - col_w - 60.0, 2).iter() {
                        text.draw(p, line, rx + 28.0, cy + 6.0, 11.0, pal.muted);
                        cy += 15.0;
                    }
                }
            }
        }
        Step::Location => {
            text.draw(
                p,
                "Where are you? This sets the time zone and clock.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 26.0;
            for (i, (city, zone)) in TIMEZONES.iter().enumerate() {
                let r = Rect::new(x, y + i as f32 * 48.0, cw, 42.0);
                row(
                    text,
                    p,
                    r,
                    city,
                    zone,
                    app.state.timezone == i,
                    pal,
                    app.hover,
                    &mut app.hits,
                    &format!("tz:{i}"),
                    "Time zone",
                    ui::Role::RadioButton,
                    false,
                );
            }
            // Generated-config preview (dry-run plan text).
            let py = y + TIMEZONES.len() as f32 * 48.0 + 14.0;
            let profile = crabby_installer::LocaleProfile::from_state(&app.state);
            let strip = Rect::new(x, py, cw, 54.0);
            p.rounded_rect(strip, 12.0, pal.card);
            p.border(strip, 12.0, 1.0, pal.border);
            text.draw_bold(
                p,
                "Would write (plan only)",
                x + 16.0,
                py + 22.0,
                12.5,
                pal.ink,
            );
            text.draw(
                p,
                &text.fit(
                    &format!(
                        "/etc/timezone: {}    /etc/localtime -> /usr/share/zoneinfo/{}",
                        profile.timezone, profile.timezone
                    ),
                    12.0,
                    cw - 32.0,
                ),
                x + 16.0,
                py + 42.0,
                12.0,
                pal.muted,
            );
        }
        Step::Keyboard => {
            text.draw(
                p,
                "Choose a keyboard layout, then test it below.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 26.0;
            for (i, (label, code)) in KEYBOARDS.iter().enumerate() {
                let r = Rect::new(x, y + i as f32 * 50.0, cw, 42.0);
                row(
                    text,
                    p,
                    r,
                    label,
                    code,
                    app.state.keyboard == i,
                    pal,
                    app.hover,
                    &mut app.hits,
                    &format!("kb:{i}"),
                    "Keyboard layout",
                    ui::Role::RadioButton,
                    false,
                );
            }
            let fy = y + KEYBOARDS.len() as f32 * 50.0 + 26.0;
            field(
                text,
                p,
                Rect::new(x, fy, cw, 44.0),
                "Type here to test your keyboard",
                &app.state.keyboard_test.clone(),
                false,
                app.focus.is_focused("field:kb_test"),
                pal,
                &mut app.hits,
                "kb_test",
            );
            let profile = crabby_installer::LocaleProfile::from_state(&app.state);
            text.draw(p, &text.fit(&format!("Would write (plan only): /etc/vconsole.conf KEYMAP={}  -  /etc/default/keyboard XKBLAYOUT=\"{}\"", profile.keyboard, profile.keyboard), 12.0, cw), x, fy + 72.0, 12.0, pal.muted);
        }
        Step::Partitions => draw_partitions(app, text, p, x, y, cw, pal),
        Step::Users => {
            text.draw(
                p,
                "Create your account. The password never leaves this machine and is never shown in the plan.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 40.0;
            let fw = (cw - 20.0) / 2.0;
            let fields: [(&str, &str, String, bool); 5] = [
                (
                    "full_name",
                    "Your name",
                    app.state.user.full_name.clone(),
                    false,
                ),
                (
                    "username",
                    "Username",
                    app.state.user.username.clone(),
                    false,
                ),
                (
                    "hostname",
                    "Computer name",
                    app.state.user.hostname.clone(),
                    false,
                ),
                (
                    "password",
                    "Password",
                    app.state.user.password.clone(),
                    true,
                ),
                (
                    "password_confirm",
                    "Confirm password",
                    app.state.user.password_confirm.clone(),
                    true,
                ),
            ];
            for (i, (id, label, value, masked)) in fields.iter().enumerate() {
                let fx = x + (i % 2) as f32 * (fw + 20.0);
                let fy = y + (i / 2) as f32 * 86.0;
                field(
                    text,
                    p,
                    Rect::new(fx, fy + 18.0, fw, 44.0),
                    label,
                    value,
                    *masked,
                    app.focus.is_focused(&format!("field:{id}")),
                    pal,
                    &mut app.hits,
                    id,
                );
            }
            let sy = y + 3.0 * 86.0 + 6.0;
            let strength = password_strength(&app.state.user.password);
            text.draw(p, "Password strength", x, sy + 12.0, 12.0, pal.muted);
            for i in 0..4 {
                let r = Rect::new(x + 150.0 + i as f32 * 56.0, sy, 48.0, 10.0);
                p.rounded_rect(
                    r,
                    5.0,
                    if i < strength {
                        if strength >= 3 {
                            pal.good
                        } else {
                            pal.warn
                        }
                    } else {
                        pal.chip
                    },
                );
            }
            text.draw(
                p,
                ["empty", "weak", "fair", "good", "strong"][strength as usize],
                x + 150.0 + 4.0 * 56.0 + 8.0,
                sy + 12.0,
                12.0,
                pal.muted,
            );
            let ty = sy + 34.0;
            let w1 = toggle(
                text,
                p,
                x,
                ty,
                "Administrator",
                app.state.user.admin,
                pal,
                &mut app.hits,
                "toggle:admin",
                false,
            );
            toggle(
                text,
                p,
                x + w1 + 14.0,
                ty,
                "Log in automatically",
                app.state.user.autologin,
                pal,
                &mut app.hits,
                "toggle:autologin",
                false,
            );
            draw_errors(app, text, p, x, ty + 58.0, cw, pal);
        }
        Step::Summary => {
            text.draw(
                p,
                "Review the plan. Next seals it and asks for typed confirmation.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 24.0;
            for (k, v) in app.state.summary_lines() {
                text.draw_bold(p, &k, x, y + 16.0, 12.5, pal.muted);
                let lines = text.wrap(&v, 12.5, cw - 170.0, 2);
                for (i, line) in lines.iter().enumerate() {
                    text.draw(
                        p,
                        line,
                        x + 170.0,
                        y + 16.0 + i as f32 * 16.0,
                        12.5,
                        pal.ink,
                    );
                }
                y += 13.0 + lines.len() as f32 * 15.0;
                p.line(
                    Point::new(x, y + 2.0),
                    Point::new(x + cw, y + 2.0),
                    1.0,
                    pal.border,
                );
                y += 8.0;
            }
            // Deep validation + bootloader panel (configgen).
            {
                let panel = Rect::new(x, y + 6.0, cw, 84.0);
                p.rounded_rect(panel, 12.0, pal.card);
                match crabby_installer::build_config_bundle(&app.state) {
                    Ok(bundle) => {
                        p.border(panel, 12.0, 1.2, pal.good);
                        text.draw_bold(
                            p,
                            &format!(
                                "Plan validation: PASS  -  {} config files generated (dry run)",
                                bundle.files.len()
                            ),
                            x + 16.0,
                            y + 30.0,
                            13.0,
                            pal.ink,
                        );
                        text.draw(p, &text.fit(&format!("Bootloader: {}  -  {} warning(s), placeholder UUIDs replaced after format", bundle.bootloader.label(), bundle.report.warnings().len()), 12.0, cw - 32.0), x + 16.0, y + 52.0, 12.0, pal.muted);
                        // Digest-sealed install manifest (manifest.rs):
                        // any later choice change changes this digest,
                        // and preflight still refuses real execution.
                        match crabby_installer::build_manifest(&app.state) {
                            Ok(m) => {
                                // Capture exactly what is
                                // displayed for approval; seal /
                                // confirm / dispatch compare
                                // against this, never against a
                                // digest re-derived later.
                                app.summary_digest = Some(m.digest_hex.clone());
                                let gates = crabby_installer::evaluate_preflight(
                                    &m,
                                    &crabby_installer::PreflightFacts::default(),
                                )
                                .len();
                                text.draw(p, &text.fit(&format!("Install manifest sha256:{}...  -  {} destructive job(s), real install refused ({} preflight gate(s) unmet)", m.short_digest(), m.destructive_jobs, gates), 12.0, cw - 32.0), x + 16.0, y + 72.0, 12.0, pal.muted);
                            }
                            Err(errors) => {
                                app.summary_digest = None;
                                text.draw(
                                    p,
                                    &text.fit(
                                        &format!(
                                            "Install manifest: not sealed - {}",
                                            errors.first().cloned().unwrap_or_default()
                                        ),
                                        12.0,
                                        cw - 32.0,
                                    ),
                                    x + 16.0,
                                    y + 72.0,
                                    12.0,
                                    pal.danger,
                                );
                            }
                        }
                    }
                    Err(report) => {
                        app.summary_digest = None;
                        p.border(panel, 12.0, 1.2, pal.danger);
                        text.draw_bold(
                            p,
                            &format!(
                                "Plan validation: {} error(s) - fix before installing",
                                report.errors().len()
                            ),
                            x + 16.0,
                            y + 30.0,
                            13.0,
                            pal.danger,
                        );
                        if let Some(first) = report.errors().first() {
                            text.draw(
                                p,
                                &text.fit(&first.message, 12.0, cw - 32.0),
                                x + 16.0,
                                y + 52.0,
                                12.0,
                                pal.muted,
                            );
                        }
                    }
                }
                y += 96.0;
            }
            if app.state.mode == PartitionMode::EraseDisk {
                let disk = app
                    .state
                    .selected_disk()
                    .map(|d| d.device.clone())
                    .unwrap_or_default();
                toggle(
                    text,
                    p,
                    x,
                    y + 8.0,
                    &format!("I understand everything on {disk} will be erased"),
                    app.state.erase_acknowledged,
                    pal,
                    &mut app.hits,
                    "toggle:ack",
                    false,
                );
            }
        }
        Step::Install => {
            app.ensure_wizard_demo();
            if let Some(run) = &app.wizard {
                let view = run.install_step_view_with(Some(&app.passphrase));
                text.draw_bold(p, &view.headline, x, y + 8.0, 17.0, pal.ink);
                let mut dy = y + 30.0;
                for line in text.wrap(&view.detail, 13.0, cw, 3) {
                    text.draw(p, &line, x, dy, 13.0, pal.muted);
                    dy += 18.0;
                }
                let bar = Rect::new(x, dy + 6.0, cw, 22.0);
                p.rounded_rect(bar, 11.0, pal.chip);
                if view.fraction > 0.0 {
                    p.rounded_rect(
                        Rect::new(bar.x(), bar.y(), bar.width() * view.fraction, bar.height()),
                        11.0,
                        CRAB,
                    );
                }
                text.draw_bold(
                    p,
                    &format!("{:.0}%", view.fraction * 100.0),
                    x,
                    dy + 58.0,
                    20.0,
                    pal.ink,
                );
                if view.secret_required {
                    text.draw(
                        p,
                        "LUKS encryption: passphrase required at execute",
                        x + 90.0,
                        dy + 58.0,
                        13.0,
                        pal.warn,
                    );
                }
                let mut jy = dy + 70.0;
                // The passphrase block needs vertical room:
                // job rows tighten when it is present.
                let job_row_h = if view.passphrase.is_some() {
                    20.0
                } else {
                    26.0
                };
                for job in &view.jobs {
                    let color = match job.state {
                        JobRowState::Done => pal.good,
                        JobRowState::Running => CRAB,
                        JobRowState::Waiting => pal.faint,
                    };
                    text.draw_bold(p, &job.module, x, jy + 14.0, 12.5, pal.ink);
                    text.draw(
                        p,
                        &text.fit(&job.title, 12.5, cw - 260.0),
                        x + 140.0,
                        jy + 14.0,
                        12.5,
                        pal.muted,
                    );
                    text.draw_right(p, job.state.label(), x + cw, jy + 14.0, 12.0, color, true);
                    jy += job_row_h;
                }
                for (code, message) in &view.refusals {
                    text.draw(
                        p,
                        &text.fit(&format!("Refused [{code}] {message}"), 12.5, cw),
                        x,
                        jy + 14.0,
                        12.5,
                        pal.danger,
                    );
                    jy += 22.0;
                }
                for line in &view.log_tail {
                    text.draw(p, &text.fit(line, 11.5, cw), x, jy + 14.0, 11.5, pal.faint);
                    jy += 18.0;
                }
                if view.primary_action == Some(("run:confirm", "Confirm target")) {
                    field(
                        text,
                        p,
                        Rect::new(x, jy + 26.0, 360.0, 44.0),
                        "Type the target device to confirm",
                        &app.typed_device.clone(),
                        false,
                        app.focus.is_focused("field:typed_device"),
                        pal,
                        &mut app.hits,
                        "typed_device",
                    );
                    jy += 78.0;
                }
                if let Some(pv) = &view.passphrase {
                    // Masked entry only: the view carries
                    // lengths, the fields draw bullets.
                    let masked = |n: usize| "\u{2022}".repeat(n);
                    field(
                        text,
                        p,
                        Rect::new(x, jy + 20.0, 300.0, 40.0),
                        "LUKS passphrase",
                        &masked(pv.passphrase_chars),
                        false,
                        app.focus.is_focused("field:luks_passphrase"),
                        pal,
                        &mut app.hits,
                        "luks_passphrase",
                    );
                    field(
                        text,
                        p,
                        Rect::new(x + 316.0, jy + 20.0, 300.0, 40.0),
                        "Confirm passphrase",
                        &masked(pv.confirm_chars),
                        false,
                        app.focus.is_focused("field:luks_confirm"),
                        pal,
                        &mut app.hits,
                        "luks_confirm",
                    );
                    text.draw(
                        p,
                        pv.status.message(),
                        x,
                        jy + 80.0,
                        12.5,
                        if pv.ready { pal.good } else { pal.warn },
                    );
                    jy += 84.0;
                }
                // Action row: primary, secondary, cancel.
                // Execute is disabled (Tab skips it, click
                // explains) until the LUKS passphrase entry is
                // ready, so the one-shot run is never burned
                // on a secret refusal.
                let mut bx = x;
                let by = jy + 12.0;
                if let Some((id, label)) = view.primary_action {
                    let blocked = id == "run:execute" && view.execute_blocked.is_some();
                    let r = Rect::new(bx, by, 230.0, 44.0);
                    chrome::button(
                        text,
                        p,
                        r,
                        label,
                        if blocked { Btn::Disabled } else { Btn::Accent },
                        pal,
                        r.contains(app.hover),
                        14.0,
                    );
                    app.hits.push_semantic(
                        r,
                        id.to_string(),
                        HitMeta::button(label).disabled(blocked),
                    );
                    bx += 244.0;
                }
                if let Some((id, label)) = view.secondary_action {
                    let blocked = id == "run:execute" && view.execute_blocked.is_some();
                    let r = Rect::new(bx, by, 160.0, 44.0);
                    chrome::button(
                        text,
                        p,
                        r,
                        label,
                        if blocked { Btn::Disabled } else { Btn::Normal },
                        pal,
                        r.contains(app.hover),
                        14.0,
                    );
                    app.hits.push_semantic(
                        r,
                        id.to_string(),
                        HitMeta::button(label).disabled(blocked),
                    );
                    bx += 174.0;
                }
                if view.cancel_available {
                    let r = Rect::new(bx, by, 160.0, 44.0);
                    chrome::button(
                        text,
                        p,
                        r,
                        "Cancel run",
                        Btn::Normal,
                        pal,
                        r.contains(app.hover),
                        14.0,
                    );
                    app.hits.push_semantic(
                        r,
                        "run:cancel".to_string(),
                        HitMeta::button("Cancel run"),
                    );
                }
                if let Some(reason) = view.execute_blocked {
                    text.draw(
                        p,
                        &text.fit(&format!("Execute unavailable: {reason}"), 12.5, cw),
                        x,
                        by + 62.0,
                        12.5,
                        pal.warn,
                    );
                }
            } else {
                // Reached by a step jump without sealing on
                // Summary (interactive/probed): no plan was
                // auto-acknowledged, sealed or confirmed.
                text.draw_bold(p, "No sealed plan", x, y + 8.0, 17.0, pal.ink);
                for (i, line) in text
                    .wrap(
                        "Review the Summary step and choose Install there to seal a plan. Jumping to this step never acknowledges the erase or seals a plan for you.",
                        13.0,
                        cw,
                        3,
                    )
                    .iter()
                    .enumerate()
                {
                    text.draw(p, line, x, y + 36.0 + i as f32 * 18.0, 13.0, pal.muted);
                }
            }
        }
        Step::Finished => {
            let c = Point::new(card.center().x, card.y() + 190.0);
            p.circle(c, 46.0, pal.good);
            p.line(
                Point::new(c.x - 20.0, c.y),
                Point::new(c.x - 6.0, c.y + 15.0),
                7.0,
                Color::WHITE,
            );
            p.line(
                Point::new(c.x - 6.0, c.y + 15.0),
                Point::new(c.x + 22.0, c.y - 16.0),
                7.0,
                Color::WHITE,
            );
            text.draw_center(
                p,
                "Helper finished",
                card.center().x,
                c.y + 96.0,
                24.0,
                pal.ink,
                true,
            );
            for (i, line) in text
                .wrap(
                    "The helper returned a finished verdict for the sealed plan. A real install still needs the QEMU and hardware gates in docs/DISTRO_INSTALLER.md.",
                    13.5,
                    cw - 160.0,
                    4,
                )
                .iter()
                .enumerate()
            {
                text.draw_center(
                    p,
                    line,
                    card.center().x,
                    c.y + 132.0 + i as f32 * 20.0,
                    13.5,
                    pal.muted,
                    false,
                );
            }
            let bw = 220.0;
            let r1 = Rect::new(card.center().x - bw - 10.0, c.y + 240.0, bw, 46.0);
            let r2 = Rect::new(card.center().x + 10.0, c.y + 240.0, bw, 46.0);
            chrome::button(
                text,
                p,
                r1,
                "Keep exploring live",
                Btn::Normal,
                pal,
                r1.contains(app.hover),
                14.0,
            );
            chrome::button(
                text,
                p,
                r2,
                "Restart (not performed)",
                Btn::Accent,
                pal,
                r2.contains(app.hover),
                14.0,
            );
            app.hits.push_semantic(
                r1,
                "nav:explore".to_string(),
                HitMeta::button("Keep exploring live"),
            );
            app.hits.push_semantic(
                r2,
                "nav:restart".to_string(),
                HitMeta::button("Restart (not performed)"),
            );
        }
    }

    // Footer per step.
    match app.state.step {
        Step::Welcome => footer(
            app,
            text,
            p,
            card,
            pal,
            None,
            "Next",
            "nav:next",
            app.state.can_advance(),
        ),
        Step::Location | Step::Keyboard | Step::Partitions | Step::Users => footer(
            app,
            text,
            p,
            card,
            pal,
            Some("nav:back"),
            "Next",
            "nav:next",
            app.state.can_advance(),
        ),
        Step::Summary => footer(
            app,
            text,
            p,
            card,
            pal,
            Some("nav:back"),
            "Install (gated)",
            "nav:install",
            app.state.can_advance(),
        ),
        Step::Install | Step::Finished => {}
    }
}

fn draw_errors(app: &App, text: &Text, p: &mut Painter, x: f32, y: f32, cw: f32, pal: &Pal) {
    let errors = app.state.step_errors(app.state.step);
    for (i, e) in errors.iter().take(3).enumerate() {
        text.draw(
            p,
            &text.fit(&format!("• {e}"), 12.5, cw),
            x,
            y + i as f32 * 19.0,
            12.5,
            pal.danger,
        );
    }
}

fn draw_partitions(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    mut y: f32,
    cw: f32,
    pal: &Pal,
) {
    text.draw(
        p,
        &format!(
            "Disks: {}. Refused targets are listed with their reason and cannot be selected.",
            app.state.data_source
        ),
        x,
        y + 6.0,
        13.0,
        pal.muted,
    );
    y += 24.0;
    // Mode cards.
    let mw = (cw - 24.0) / 3.0;
    for (i, mode) in PartitionMode::ALL.iter().enumerate() {
        let r = Rect::new(x + i as f32 * (mw + 12.0), y, mw, 76.0);
        let selected = app.state.mode == *mode;
        p.rounded_rect(r, 12.0, if selected { pal.card_sel } else { pal.card });
        p.border(
            r,
            12.0,
            if selected { 1.6 } else { 1.0 },
            if selected { pal.info } else { pal.border },
        );
        text.draw_bold(p, mode.title(), r.x() + 14.0, r.y() + 24.0, 13.5, pal.ink);
        for (j, line) in text
            .wrap(mode.blurb(), 11.5, mw - 28.0, 3)
            .iter()
            .enumerate()
        {
            text.draw(
                p,
                line,
                r.x() + 14.0,
                r.y() + 44.0 + j as f32 * 15.0,
                11.5,
                pal.muted,
            );
        }
        let id = match mode {
            PartitionMode::EraseDisk => "mode:erase",
            PartitionMode::Alongside => "mode:alongside",
            PartitionMode::Manual => "mode:manual",
        };
        app.hits.push_semantic(
            r,
            id.to_string(),
            HitMeta::button(mode.title())
                .role(ui::Role::RadioButton)
                .selected(selected)
                .checked(selected)
                .group("Partition mode"),
        );
    }
    y += 92.0;
    // Disk rows (capped: offerable first, refused/virtual
    // overflow summarised, never silently dropped).
    let shown = app.state.disks.len().min(5);
    for (i, disk) in app.state.disks.clone().iter().take(shown).enumerate() {
        let r = Rect::new(x, y + i as f32 * 44.0, cw, 38.0);
        let detail = format!(
            "{} GiB{}",
            disk.size_gib,
            if disk.is_boot_medium {
                " · live medium (refused)"
            } else if disk.refusal.is_some() {
                " · refused target"
            } else {
                ""
            }
        );
        row(
            text,
            p,
            r,
            &format!("{} — {}", disk.device, disk.model),
            &detail,
            app.state.disk == i,
            pal,
            app.hover,
            &mut app.hits,
            &format!("disk:{i}"),
            "Target disk",
            ui::Role::RadioButton,
            disk.refusal.is_some(),
        );
    }
    y += shown as f32 * 44.0 + 14.0;
    if app.state.disks.len() > shown {
        text.draw(
            p,
            &format!(
                "+ {} more device(s) not shown (refused/virtual; full list: --probe-disks)",
                app.state.disks.len() - shown
            ),
            x,
            y - 6.0,
            12.0,
            pal.muted,
        );
        y += 18.0;
    }

    if app.state.mode == PartitionMode::Alongside {
        text.draw_bold(p, "Space for Crabby Linux", x, y + 22.0, 13.0, pal.ink);
        let minus = Rect::new(x + 230.0, y, 44.0, 36.0);
        let plus = Rect::new(x + 380.0, y, 44.0, 36.0);
        chrome::button(
            text,
            p,
            minus,
            "-",
            Btn::Normal,
            pal,
            minus.contains(app.hover),
            16.0,
        );
        chrome::button(
            text,
            p,
            plus,
            "+",
            Btn::Normal,
            pal,
            plus.contains(app.hover),
            16.0,
        );
        app.hits.push_semantic(
            minus,
            "alongside:-".to_string(),
            HitMeta::button("Decrease space for Crabby Linux"),
        );
        app.hits.push_semantic(
            plus,
            "alongside:+".to_string(),
            HitMeta::button("Increase space for Crabby Linux"),
        );
        text.draw_center(
            p,
            &format!("{} GiB", app.state.alongside_gib),
            x + 327.0,
            y + 24.0,
            14.0,
            pal.ink,
            true,
        );
        y += 50.0;
    }
    if app.state.mode == PartitionMode::Manual {
        if let Some(disk) = app.state.selected_disk().cloned() {
            // One row per existing partition: identity at
            // MiB precision (sub-GiB ESP/bios_grub must not
            // read "0 GiB"), then a set-only radio button per
            // role — root, the firmware's boot partition
            // (ESP on UEFI, bios_grub/EF02 on BIOS), optional
            // /home and swap. Keyboard/a11y follow the
            // root/ESP pattern: RadioButton role, checked
            // state, one group per role so arrows move
            // within the role across partitions.
            let uefi = app.state.requirements.uefi;
            for (i, part) in disk.partitions.iter().enumerate() {
                let ry = y + i as f32 * 40.0;
                let label = format!(
                    "{}  {}  {}  {}{}",
                    part.name,
                    format_size_mib(part.effective_size_mib()),
                    part.fs,
                    part.label,
                    if part.uuid.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "  uuid:{}",
                            part.uuid.get(..part.uuid.len().min(13)).unwrap_or(
                                &part.uuid[..part
                                    .uuid
                                    .char_indices()
                                    .map(|(i, _)| i)
                                    .take_while(|i| *i <= 13)
                                    .last()
                                    .unwrap_or(0)]
                            )
                        )
                    }
                );
                text.draw(
                    p,
                    &text.fit(&label, 12.5, cw - 404.0),
                    x,
                    ry + 22.0,
                    12.5,
                    pal.ink,
                );
                let roles: [(&str, String, String, &str, bool); 4] = [
                    (
                        "Use as /",
                        format!("manual-root:{i}"),
                        format!("Use {} as root", part.name),
                        "Root partition",
                        app.state.manual_root == Some(i),
                    ),
                    if uefi {
                        (
                            "Use as EFI",
                            format!("manual-esp:{i}"),
                            format!("Use {} as EFI system partition", part.name),
                            "EFI system partition",
                            app.state.manual_esp == Some(i),
                        )
                    } else {
                        (
                            "Use as BIOS",
                            format!("manual-bios-grub:{i}"),
                            format!("Use {} as BIOS boot partition (bios_grub, EF02)", part.name),
                            "BIOS boot partition",
                            app.state.manual_bios_grub == Some(i),
                        )
                    },
                    (
                        "Use as /home",
                        format!("manual-home:{i}"),
                        format!("Use {} as home partition", part.name),
                        "Home partition",
                        app.state.manual_home == Some(i),
                    ),
                    (
                        "Use as swap",
                        format!("manual-swap:{i}"),
                        format!("Use {} as swap partition", part.name),
                        "Swap partition",
                        app.state.manual_swap == Some(i),
                    ),
                ];
                for (j, (button, id, a11y_label, group, selected)) in roles.into_iter().enumerate()
                {
                    let r = Rect::new(x + cw - 392.0 + j as f32 * 100.0, ry, 92.0, 34.0);
                    chrome::button(
                        text,
                        p,
                        r,
                        button,
                        if selected { Btn::Selected } else { Btn::Normal },
                        pal,
                        r.contains(app.hover),
                        12.5,
                    );
                    app.hits.push_semantic(
                        r,
                        id,
                        HitMeta::button(a11y_label)
                            .role(ui::Role::RadioButton)
                            .selected(selected)
                            .checked(selected)
                            .group(group),
                    );
                }
            }
            y += disk.partitions.len() as f32 * 40.0 + 6.0;
            // Home-format toggle plus explicit clears for the
            // optional selections. The note states the format
            // rules the plan enforces: home kept unless
            // formatted here, swap always mkswap, ESP/bios_grub
            // never formatted.
            let mut tx = x;
            tx += toggle(
                text,
                p,
                tx,
                y,
                "Format /home partition",
                app.state.manual_home_format,
                pal,
                &mut app.hits,
                "toggle:manual-home-format",
                false,
            ) + 12.0;
            for (label, id, enabled) in [
                (
                    "Clear /home",
                    "manual-clear-home",
                    app.state.manual_home.is_some(),
                ),
                (
                    "Clear swap",
                    "manual-clear-swap",
                    app.state.manual_swap.is_some(),
                ),
            ] {
                let r = Rect::new(tx, y, 108.0, 36.0);
                chrome::button(
                    text,
                    p,
                    r,
                    label,
                    if enabled { Btn::Normal } else { Btn::Disabled },
                    pal,
                    r.contains(app.hover),
                    12.5,
                );
                app.hits.push_semantic(
                    r,
                    id.to_string(),
                    HitMeta::button(label).disabled(!enabled),
                );
                tx += 120.0;
            }
            text.draw(
                p,
                &text.fit(
                    "off keeps existing /home contents; swap is mkswap, ESP/BIOS boot never formatted",
                    11.5,
                    (x + cw - tx).max(0.0),
                ),
                tx,
                y + 23.0,
                11.5,
                pal.muted,
            );
            y += 48.0;
        }
    }

    // Layout bar.
    let layout = app.state.layout();
    let total: u64 = layout.iter().map(|p| p.effective_size_mib()).sum();
    if total > 0 {
        chrome::heading(text, p, "Planned layout", x, y + 14.0, pal);
        let bar = Rect::new(x, y + 26.0, cw, 30.0);
        let colors = [
            CRAB,
            chrome::hex(0x2563eb),
            chrome::hex(0x1f7a4d),
            chrome::hex(0x7c3aed),
        ];
        // Minimum visible segment (EFI/swap would be slivers at
        // true proportion); the legend carries exact sizes.
        let min_seg = 22.0f32;
        let flex = (bar.width() - min_seg * layout.len() as f32).max(0.0);
        let mut bx = bar.x();
        for (i, part) in layout.iter().enumerate() {
            let bw = min_seg + flex * part.effective_size_mib() as f32 / total as f32;
            p.fill_rect(
                Rect::new(bx, bar.y(), bw.max(2.0), bar.height()),
                colors[i % colors.len()],
            );
            if bw > 90.0 {
                text.draw_center(
                    p,
                    &format!(
                        "{} {}",
                        part.mount,
                        format_size_mib(part.effective_size_mib())
                    ),
                    bx + bw / 2.0,
                    bar.center().y + 4.0,
                    11.5,
                    Color::WHITE,
                    true,
                );
            }
            bx += bw;
        }
        p.border(bar, 6.0, 1.0, pal.border);
        let legend = layout
            .iter()
            .map(|p| {
                format!(
                    "{} {} {} ({})",
                    p.mount,
                    format_size_mib(p.effective_size_mib()),
                    p.fs,
                    p.note
                )
            })
            .collect::<Vec<_>>()
            .join("   ·   ");
        for (i, line) in text.wrap(&legend, 11.5, cw, 2).iter().enumerate() {
            text.draw(p, line, x, y + 76.0 + i as f32 * 16.0, 11.5, pal.muted);
        }
        y += 112.0;
    }

    // Options row.
    let mut tx = x;
    tx += toggle(
        text,
        p,
        tx,
        y,
        "Encrypt root (LUKS)",
        app.state.encrypt_root,
        pal,
        &mut app.hits,
        "toggle:encrypt",
        false,
    ) + 12.0;
    tx += toggle(
        text,
        p,
        tx,
        y,
        "Separate /home",
        app.state.separate_home,
        pal,
        &mut app.hits,
        "toggle:home",
        false,
    ) + 12.0;
    tx += toggle(
        text,
        p,
        tx,
        y,
        "Swap 4 GiB",
        app.state.swap,
        pal,
        &mut app.hits,
        "toggle:swap",
        false,
    ) + 12.0;
    for (label, fs, id) in [
        ("ext4", RootFs::Ext4, "fs:ext4"),
        ("btrfs", RootFs::Btrfs, "fs:btrfs"),
    ] {
        let r = Rect::new(tx, y, 76.0, 36.0);
        chrome::button(
            text,
            p,
            r,
            label,
            if app.state.root_fs == fs {
                Btn::Selected
            } else {
                Btn::Normal
            },
            pal,
            r.contains(app.hover),
            12.5,
        );
        app.hits.push_semantic(
            r,
            id.to_string(),
            HitMeta::button(format!("Root filesystem {label}"))
                .role(ui::Role::RadioButton)
                .selected(app.state.root_fs == fs)
                .checked(app.state.root_fs == fs)
                .group("Root filesystem"),
        );
        tx += 88.0;
    }
    y += 52.0;
    // Persistence row.
    let persist_on = app.state.persistence.is_some();
    let mut tx = x;
    tx += toggle(
        text,
        p,
        tx,
        y,
        "Live persistence (home-only)",
        persist_on,
        pal,
        &mut app.hits,
        "toggle:persist",
        false,
    ) + 12.0;
    if let Some(plan) = app.state.persistence.clone() {
        let enc_r = Rect::new(tx, y, 210.0, 36.0);
        chrome::button(
            text,
            p,
            enc_r,
            match plan.encryption {
                Encryption::Luks => "LUKS (default)",
                Encryption::None => "Unencrypted (warned)",
            },
            Btn::Normal,
            pal,
            enc_r.contains(app.hover),
            12.5,
        );
        app.hits.push_semantic(
            enc_r,
            "persist-enc".to_string(),
            HitMeta::button(match plan.encryption {
                Encryption::Luks => "Persistence encryption: LUKS (default)",
                Encryption::None => "Persistence encryption: unencrypted (warned)",
            }),
        );
        tx += 222.0;
        let minus = Rect::new(tx, y, 40.0, 36.0);
        let plus = Rect::new(tx + 128.0, y, 40.0, 36.0);
        chrome::button(
            text,
            p,
            minus,
            "-",
            Btn::Normal,
            pal,
            minus.contains(app.hover),
            15.0,
        );
        chrome::button(
            text,
            p,
            plus,
            "+",
            Btn::Normal,
            pal,
            plus.contains(app.hover),
            15.0,
        );
        app.hits.push_semantic(
            minus,
            "persist:-".to_string(),
            HitMeta::button("Decrease persistence size"),
        );
        app.hits.push_semantic(
            plus,
            "persist:+".to_string(),
            HitMeta::button("Increase persistence size"),
        );
        text.draw_center(
            p,
            &format!("{} GiB", plan.size_gib),
            tx + 84.0,
            y + 24.0,
            13.0,
            pal.ink,
            true,
        );
    }
    draw_errors(app, text, p, x, y + 54.0, cw, pal);
}

fn draw_firstboot(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    side: Rect,
    card: Rect,
    pal: &Pal,
    glass: bool,
) {
    let titles: Vec<&str> = FirstBootStep::ALL.iter().map(|s| s.title()).collect();
    sidebar(
        app,
        text,
        p,
        side,
        pal,
        &titles,
        app.fb.step.index(),
        "Crabby Linux",
        "First-boot setup",
    );
    content_card(p, card, pal, glass);
    let x = card.x() + 28.0;
    let cw = card.width() - 56.0;
    let mut y = card.y() + 30.0;
    text.draw_bold(p, app.fb.step.title(), x, y + 8.0, 22.0, pal.ink);
    y += 40.0;
    match app.fb.step {
        FirstBootStep::Welcome => {
            chrome::crab_mark(p, Point::new(card.center().x, y + 90.0), 54.0, CRAB);
            text.draw_center(
                p,
                "Welcome to Crabby Linux",
                card.center().x,
                y + 190.0,
                24.0,
                pal.ink,
                true,
            );
            for (i, line) in text
                .wrap(
                    "A few choices and you are done: language and region, appearance, default apps, privacy and updates. This runs once for your home folder; you can change everything later in Settings.",
                    13.5,
                    cw - 180.0,
                    4,
                )
                .iter()
                .enumerate()
            {
                text.draw_center(p, line, card.center().x, y + 226.0 + i as f32 * 20.0, 13.5, pal.muted, false);
            }
        }
        FirstBootStep::Locale => {
            text.draw(
                p,
                "Saved to your user settings. System locale and keymap apply is not wired yet; tap a row to change it.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 52.0;
            let rows: [(&str, String, &str); 3] = [
                (
                    "Language",
                    app.fb.language_choice().0.to_string(),
                    "fb:locale-language",
                ),
                (
                    "Keyboard",
                    app.fb.keyboard_choice().0.to_string(),
                    "fb:locale-keyboard",
                ),
                (
                    "Time zone",
                    app.fb.timezone_choice().1.to_string(),
                    "fb:locale-timezone",
                ),
            ];
            for (label, detail, id) in rows {
                let r = Rect::new(x, y, cw, 58.0);
                row(
                    text,
                    p,
                    r,
                    label,
                    &detail,
                    false,
                    pal,
                    app.hover,
                    &mut app.hits,
                    id,
                    // Cycle buttons, not radios: no roving
                    // group, so arrows do not move focus
                    // between them without selecting.
                    "",
                    ui::Role::Button,
                    false,
                );
                y += 72.0;
            }
        }
        FirstBootStep::Appearance => {
            text.draw(
                p,
                "Pick a theme and accent. Applied live.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 30.0;
            let tw = (cw - 24.0) / 3.0;
            for (i, theme) in ThemeChoice::ALL.iter().enumerate() {
                let r = Rect::new(x + i as f32 * (tw + 12.0), y, tw, 150.0);
                let selected = app.fb.theme == *theme;
                let preview = match theme {
                    ThemeChoice::Light => chrome::hex(0xe9eef5),
                    ThemeChoice::Dark => chrome::hex(0x141a23),
                    ThemeChoice::Glass => chrome::hex(0x1a3456),
                };
                p.rounded_rect(r, 14.0, preview);
                p.border(
                    r,
                    14.0,
                    if selected { 2.2 } else { 1.0 },
                    if selected { CRAB } else { pal.border },
                );
                p.rounded_rect(
                    Rect::new(r.x() + 16.0, r.y() + 16.0, tw - 32.0, 26.0),
                    8.0,
                    chrome::hex(0x10243e),
                );
                p.rounded_rect(
                    Rect::new(r.x() + 16.0, r.y() + 54.0, tw - 32.0, 52.0),
                    8.0,
                    if *theme == ThemeChoice::Light {
                        Color::WHITE
                    } else {
                        chrome::hex(0x232e3d)
                    },
                );
                text.draw_center(
                    p,
                    theme.label(),
                    r.center().x,
                    r.bottom() - 18.0,
                    14.0,
                    // Label sits on the preview card, not the
                    // window: Light preview is pale in every
                    // window theme, so its label is fixed dark
                    // (pal.ink is white in Dark/Glass).
                    if *theme == ThemeChoice::Light {
                        chrome::hex(0x10243e)
                    } else {
                        Color::WHITE
                    },
                    true,
                );
                let id = match theme {
                    ThemeChoice::Light => "fb:theme:light",
                    ThemeChoice::Dark => "fb:theme:dark",
                    ThemeChoice::Glass => "fb:theme:glass",
                };
                app.hits.push_semantic(
                    r,
                    id.to_string(),
                    HitMeta::button(format!("{} theme", theme.label()))
                        .role(ui::Role::RadioButton)
                        .selected(selected)
                        .checked(selected)
                        .group("First-boot theme"),
                );
            }
            y += 186.0;
            chrome::heading(text, p, "Accent", x, y + 14.0, pal);
            y += 34.0;
            for (i, (name, hex)) in ACCENTS.iter().enumerate() {
                let cx = x + 34.0 + i as f32 * 92.0;
                let v = u32::from_str_radix(&hex[1..], 16).unwrap_or(0xe85d26);
                p.circle(Point::new(cx, y + 28.0), 26.0, chrome::hex(v));
                if app.fb.accent == i {
                    p.circle_border(Point::new(cx, y + 28.0), 31.0, 2.4, CRAB);
                }
                text.draw_center(p, name, cx, y + 76.0, 11.0, pal.muted, false);
                app.hits.push_semantic(
                    Rect::new(cx - 34.0, y - 4.0, 68.0, 92.0),
                    format!("fb:accent:{i}"),
                    HitMeta::button(format!("Accent {name}"))
                        .role(ui::Role::RadioButton)
                        .selected(app.fb.accent == i)
                        .checked(app.fb.accent == i)
                        .group("Accent"),
                );
            }
        }
        FirstBootStep::Defaults => {
            text.draw(
                p,
                "The Crabby suite handles files, text, images, PDF and archives. Browser and Mail are early shells; keep or drop them as defaults.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 52.0;
            let rows: [(&str, &str, bool, &str); 3] = [
                (
                    "Crabby Browser for web links",
                    "http / https / html",
                    app.fb.browser_default,
                    "fb:browser",
                ),
                (
                    "Crabby Mail for email links",
                    "mailto (sync is stubbed)",
                    app.fb.mail_default,
                    "fb:mail",
                ),
                (
                    "Open CrabbyFiles when finished",
                    "your home folder",
                    app.fb.open_files_on_finish,
                    "fb:open-files",
                ),
            ];
            for (label, detail, on, id) in rows {
                toggle(
                    text,
                    p,
                    x,
                    y,
                    &format!("{label}  ·  {detail}"),
                    on,
                    pal,
                    &mut app.hits,
                    id,
                    false,
                );
                y += 56.0;
            }
        }
        FirstBootStep::Privacy => {
            text.draw(
                p,
                "Crabby collects no telemetry. That toggle is locked off, not a choice we nudge you through.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 52.0;
            toggle(
                text,
                p,
                x,
                y,
                "Telemetry (locked off)",
                false,
                pal,
                &mut app.hits,
                "fb:telemetry-locked",
                true,
            );
            y += 56.0;
            let rows: [(&str, bool, &str); 3] = [
                (
                    "Recent files in CrabbyFiles",
                    app.fb.recent_files,
                    "fb:recent",
                ),
                (
                    "Clipboard history in the shell",
                    app.fb.clipboard_history,
                    "fb:clipboard",
                ),
                (
                    "Agent access (deny-by-default, per-action confirm)",
                    app.fb.agent_access,
                    "fb:agent",
                ),
            ];
            for (label, on, id) in rows {
                toggle(text, p, x, y, label, on, pal, &mut app.hits, id, false);
                y += 56.0;
            }
        }
        FirstBootStep::Updates => {
            text.draw(
                p,
                "System updates come from Debian; Crabby suite updates are announced, never silently installed.",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 40.0;
            for (label, channel, id) in [
                ("Stable", UpdateChannel::Stable, "fb:updates-stable"),
                ("Manual only", UpdateChannel::Manual, "fb:updates-manual"),
            ] {
                let r = Rect::new(x, y, cw, 58.0);
                row(
                    text,
                    p,
                    r,
                    label,
                    channel.label(),
                    app.fb.updates == channel,
                    pal,
                    app.hover,
                    &mut app.hits,
                    id,
                    "Update channel",
                    ui::Role::RadioButton,
                    false,
                );
                y += 72.0;
            }
        }
        FirstBootStep::Done => {
            text.draw(
                p,
                "Here is what finishing applies:",
                x,
                y + 6.0,
                13.0,
                pal.muted,
            );
            y += 36.0;
            for line in app.fb.apply_plan() {
                text.draw(p, "•", x, y + 14.0, 13.0, CRAB);
                for (i, wrapped) in text.wrap(&line, 13.0, cw - 30.0, 2).iter().enumerate() {
                    text.draw(
                        p,
                        wrapped,
                        x + 22.0,
                        y + 14.0 + i as f32 * 18.0,
                        13.0,
                        pal.ink,
                    );
                }
                y += 40.0;
            }
        }
    }
    match app.fb.step {
        FirstBootStep::Welcome => footer(
            app,
            text,
            p,
            card,
            pal,
            None,
            "Get started",
            "fb:next",
            true,
        ),
        FirstBootStep::Done => footer(
            app,
            text,
            p,
            card,
            pal,
            Some("fb:back"),
            "Finish",
            "fb:finish",
            true,
        ),
        _ => footer(
            app,
            text,
            p,
            card,
            pal,
            Some("fb:back"),
            "Next",
            "fb:next",
            true,
        ),
    }
}

// ---------- CLI ----------

struct Args {
    theme: Option<ThemeKind>,
    render: Option<String>,
    step: Option<Step>,
    fb_step: Option<FirstBootStep>,
    first_boot: bool,
    dry_run_plan: bool,
    json: bool,
    persistence_plan: bool,
    persistence_status: bool,
    check_persistence: Option<Option<String>>,
    first_boot_plan: bool,
    config_bundle: bool,
    install_manifest: bool,
    preflight: bool,
    probe_disks: bool,
    probe_requirements: bool,
    probe_hardware: bool,
    sandbox_image: Option<String>,
    install_probe_root: Option<String>,
    install_probe_token: Option<String>,
    sandbox_digest: Option<String>,
    journal_status: Option<String>,
    recovery_journal: Option<String>,
    recovery_notice: Option<String>,
    recovery_manifest: Option<String>,
    demo: bool,
    probed: bool,
    help: bool,
}

fn parse_args() -> Result<Args, String> {
    parse_args_from(utf8_args(std::env::args_os().skip(1))?.into_iter())
}

/// Strict parsing: a repeated flag, a value flag swallowing the
/// next flag, or conflicting mode/GUI flags are refused (rc2 in
/// main) instead of silently overwriting or winning by dispatch
/// order — `--sandbox-image A --sandbox-image B` must never
/// quietly retarget the write, and `--probe-disks --theme dark`
/// must not pretend the theme applied.
fn parse_args_from<I: Iterator<Item = String>>(args: I) -> Result<Args, String> {
    let mut a = Args {
        theme: None,
        render: None,
        step: None,
        fb_step: None,
        first_boot: false,
        dry_run_plan: false,
        json: false,
        persistence_plan: false,
        persistence_status: false,
        check_persistence: None,
        first_boot_plan: false,
        config_bundle: false,
        install_manifest: false,
        preflight: false,
        probe_disks: false,
        probe_requirements: false,
        probe_hardware: false,
        sandbox_image: None,
        install_probe_root: None,
        install_probe_token: None,
        sandbox_digest: None,
        journal_status: None,
        recovery_journal: None,
        recovery_notice: None,
        recovery_manifest: None,
        demo: false,
        probed: false,
        help: false,
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = args.peekable();
    while let Some(arg) = it.next() {
        // Canonical name for repeat detection (aliases share one).
        let canon: Option<&'static str> = match arg.as_str() {
            "--help" | "-h" => Some("--help"),
            "--first-boot" => Some("--first-boot"),
            "--dry-run-plan" => Some("--dry-run-plan"),
            "--json" => Some("--json"),
            "--persistence-plan" => Some("--persistence-plan"),
            "--persistence-status" => Some("--persistence-status"),
            "--first-boot-plan" => Some("--first-boot-plan"),
            "--config-bundle" | "--bootloader-config" => Some("--config-bundle"),
            "--install-manifest" => Some("--install-manifest"),
            "--preflight" => Some("--preflight"),
            "--probe-disks" => Some("--probe-disks"),
            "--probe-requirements" => Some("--probe-requirements"),
            "--probe-hardware" => Some("--probe-hardware"),
            "--sandbox-image" => Some("--sandbox-image"),
            "--sandbox-digest" => Some("--sandbox-digest"),
            "--journal-status" => Some("--journal-status"),
            "--recovery-journal" => Some("--recovery-journal"),
            "--recovery-notice" => Some("--recovery-notice"),
            "--recovery-manifest" => Some("--recovery-manifest"),
            "--write-install-probe-token" => Some("--write-install-probe-token"),
            "--demo" => Some("--demo"),
            "--probed" => Some("--probed"),
            "--check-persistence" => Some("--check-persistence"),
            "--theme" => Some("--theme"),
            "--render" => Some("--render"),
            "--step" => Some("--step"),
            "--fb-step" => Some("--fb-step"),
            _ => None,
        };
        if let Some(name) = canon {
            if seen.contains(&name) {
                return Err(format!("repeated argument {name} (try --help)"));
            }
            seen.push(name);
        }
        let value = |it: &mut std::iter::Peekable<I>, name: &str| match it.next() {
            None => Err(format!("{name} needs a value")),
            Some(v) if v.is_empty() || v.starts_with('-') => {
                Err(format!("{name} needs a non-empty value, got {v:?}"))
            }
            Some(v) => Ok(v),
        };
        match arg.as_str() {
            "--help" | "-h" => a.help = true,
            "--first-boot" => a.first_boot = true,
            "--dry-run-plan" => a.dry_run_plan = true,
            "--json" => a.json = true,
            "--persistence-plan" => a.persistence_plan = true,
            "--persistence-status" => a.persistence_status = true,
            "--first-boot-plan" => a.first_boot_plan = true,
            "--config-bundle" | "--bootloader-config" => a.config_bundle = true,
            "--install-manifest" => a.install_manifest = true,
            "--preflight" => a.preflight = true,
            "--probe-disks" => a.probe_disks = true,
            "--probe-requirements" => a.probe_requirements = true,
            "--probe-hardware" => a.probe_hardware = true,
            "--sandbox-image" => a.sandbox_image = Some(value(&mut it, "--sandbox-image")?),
            "--sandbox-digest" => a.sandbox_digest = Some(value(&mut it, "--sandbox-digest")?),
            "--journal-status" => a.journal_status = Some(value(&mut it, "--journal-status")?),
            "--recovery-journal" => {
                a.recovery_journal = Some(value(&mut it, "--recovery-journal")?)
            }
            "--recovery-notice" => a.recovery_notice = Some(value(&mut it, "--recovery-notice")?),
            "--recovery-manifest" => {
                a.recovery_manifest = Some(value(&mut it, "--recovery-manifest")?)
            }
            "--write-install-probe-token" => {
                a.install_probe_root = Some(value(&mut it, "--write-install-probe-token")?);
                a.install_probe_token = Some(value(&mut it, "--write-install-probe-token")?);
            }
            "--demo" => a.demo = true,
            "--probed" => a.probed = true,
            "--check-persistence" => {
                a.check_persistence = Some(None);
            }
            "--theme" => {
                let v = value(&mut it, "--theme")?;
                a.theme = Some(
                    chrome::theme_from_str(&v)
                        .ok_or_else(|| format!("unknown theme {v:?} (light|dark|glass)"))?,
                );
            }
            "--render" => a.render = Some(value(&mut it, "--render")?),
            "--step" => {
                let v = value(&mut it, "--step")?;
                a.step = Some(Step::from_name(&v).ok_or_else(|| format!("unknown step {v:?}"))?);
            }
            "--fb-step" => {
                let v = value(&mut it, "--fb-step")?;
                a.first_boot = true;
                a.fb_step = Some(
                    FirstBootStep::from_name(&v)
                        .ok_or_else(|| format!("unknown first-boot step {v:?}"))?,
                );
            }
            other if a.check_persistence == Some(None) && !other.starts_with('-') => {
                a.check_persistence = Some(Some(other.to_string()));
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    // One CLI mode at a time; GUI flags do not combine with one.
    let modes: Vec<&str> = [
        ("--dry-run-plan", a.dry_run_plan),
        ("--persistence-plan", a.persistence_plan),
        ("--persistence-status", a.persistence_status),
        ("--check-persistence", a.check_persistence.is_some()),
        ("--config-bundle", a.config_bundle),
        ("--install-manifest", a.install_manifest),
        ("--preflight", a.preflight),
        ("--probe-disks", a.probe_disks),
        ("--probe-requirements", a.probe_requirements),
        ("--probe-hardware", a.probe_hardware),
        ("--sandbox-image", a.sandbox_image.is_some()),
        ("--journal-status", a.journal_status.is_some()),
        ("--recovery-notice", a.recovery_notice.is_some()),
        (
            "--write-install-probe-token",
            a.install_probe_root.is_some(),
        ),
        ("--first-boot-plan", a.first_boot_plan),
    ]
    .into_iter()
    .filter(|(_, on)| *on)
    .map(|(name, _)| name)
    .collect();
    if modes.len() > 1 {
        return Err(format!(
            "conflicting modes {} (pick one, try --help)",
            modes.join(" + ")
        ));
    }
    if a.help && seen.len() > 1 {
        return Err("--help takes no other arguments".to_string());
    }
    if a.demo && a.probed {
        return Err("--demo and --probed conflict (pick one data source)".to_string());
    }
    if a.sandbox_digest.is_some() && a.sandbox_image.is_none() {
        return Err("--sandbox-digest needs --sandbox-image".to_string());
    }
    if a.json && !(a.dry_run_plan || a.install_manifest || a.probe_disks) {
        return Err(
            "--json only applies to --dry-run-plan, --install-manifest, --probe-disks".to_string(),
        );
    }
    // --recovery-manifest is a modifier, not a mode: it
    // combines with the GUI launch (like --recovery-journal)
    // and with --recovery-notice, and conflicts with every
    // other standalone mode exactly as --recovery-journal
    // does.
    if a.recovery_manifest.is_some() && !modes.is_empty() && modes[0] != "--recovery-notice" {
        return Err(format!(
            "{} cannot combine with --recovery-manifest (recovery modifier)",
            modes[0]
        ));
    }
    if !modes.is_empty() {
        let gui: Vec<&str> = [
            ("--theme", a.theme.is_some()),
            ("--recovery-journal", a.recovery_journal.is_some()),
            ("--render", a.render.is_some()),
            ("--step", a.step.is_some()),
            ("--fb-step", a.fb_step.is_some()),
            ("--first-boot", a.first_boot),
            ("--demo", a.demo),
            ("--probed", a.probed),
        ]
        .into_iter()
        .filter(|(_, on)| *on)
        .map(|(name, _)| name)
        .collect();
        if !gui.is_empty() {
            return Err(format!(
                "{} cannot combine with {} (GUI-only)",
                modes[0],
                gui.join(" + ")
            ));
        }
    }
    if a.step.is_some() && a.first_boot {
        return Err("--step is the installer wizard; use --fb-step with --first-boot".to_string());
    }
    Ok(a)
}

#[cfg(test)]
mod cli_tests {
    use super::parse_args_from;

    fn parse(v: &[&str]) -> Result<super::Args, String> {
        parse_args_from(v.iter().map(|s| s.to_string()))
    }

    #[test]
    fn valid_invocations_still_parse() {
        assert!(parse(&[]).is_ok());
        assert!(parse(&["--probe-disks", "--json"]).is_ok());
        assert!(parse(&["--check-persistence", "persistence.conf"]).is_ok());
        assert!(parse(&["--check-persistence"]).is_ok());
        assert!(parse(&["--sandbox-image", "img", "--sandbox-digest", "abc"]).is_ok());
        assert!(parse(&["--write-install-probe-token", "/mnt/root", "tok-1"]).is_ok());
        assert!(parse(&[
            "--step",
            "partitions",
            "--theme",
            "glass",
            "--render",
            "o.png"
        ])
        .is_ok());
        assert!(parse(&["--first-boot", "--fb-step", "appearance"]).is_ok());
        assert!(parse(&["--demo"]).is_ok());
        assert!(parse(&["--journal-status", "journal.txt"]).is_ok());
        assert!(parse(&["--recovery-notice", "journal.txt"]).is_ok());
        assert!(parse(&["--recovery-journal", "journal.txt"]).is_ok());
        // --recovery-journal is a GUI modifier like --theme:
        // it combines with the other GUI flags.
        let a = parse(&[
            "--recovery-journal",
            "journal.txt",
            "--render",
            "o.png",
            "--step",
            "welcome",
            "--theme",
            "dark",
            "--demo",
        ])
        .unwrap();
        assert_eq!(a.recovery_journal.as_deref(), Some("journal.txt"));
        assert!(parse(&["--recovery-journal", "journal.txt", "--probed"]).is_ok());
        let a = parse(&["--recovery-notice", "journal.txt"]).unwrap();
        assert_eq!(a.recovery_notice.as_deref(), Some("journal.txt"));
        // --recovery-manifest is a modifier: it combines
        // with --recovery-notice and with the GUI launch
        // (alone, with --recovery-journal, and with the
        // other GUI flags), never standing as a mode.
        let a = parse(&[
            "--recovery-notice",
            "journal.txt",
            "--recovery-manifest",
            "manifest.txt",
        ])
        .unwrap();
        assert_eq!(a.recovery_manifest.as_deref(), Some("manifest.txt"));
        assert!(parse(&["--recovery-manifest", "manifest.txt"]).is_ok());
        assert!(parse(&[
            "--recovery-journal",
            "journal.txt",
            "--recovery-manifest",
            "manifest.txt",
        ])
        .is_ok());
        assert!(parse(&[
            "--recovery-manifest",
            "manifest.txt",
            "--render",
            "o.png",
            "--step",
            "welcome",
            "--theme",
            "dark",
            "--demo",
        ])
        .is_ok());
        assert!(parse(&["--recovery-manifest", "manifest.txt", "--probed"]).is_ok());
    }

    #[test]
    fn repeated_and_flag_swallowing_refused() {
        for v in [
            vec!["--sandbox-image", "a", "--sandbox-image", "b"],
            vec![
                "--write-install-probe-token",
                "/r",
                "t",
                "--write-install-probe-token",
                "/r2",
                "t2",
            ],
            vec!["--theme", "dark", "--theme", "light"],
            vec![
                "--check-persistence",
                "a.conf",
                "--check-persistence",
                "b.conf",
            ],
            vec!["--config-bundle", "--bootloader-config"],
            vec!["--sandbox-image", "--sandbox-digest", "abc"],
            vec!["--theme"],
            vec!["--bogus"],
            vec!["--sandbox-image", ""],
            vec!["--render", "-x.png"],
            vec!["--journal-status", "a", "--journal-status", "b"],
            vec!["--journal-status"],
            vec!["--journal-status", "--probe-disks"],
            vec!["--journal-status", ""],
            vec!["--recovery-journal", "a", "--recovery-journal", "b"],
            vec!["--recovery-journal"],
            vec!["--recovery-journal", "--render", "o.png"],
            vec!["--recovery-journal", ""],
            vec!["--recovery-notice", "a", "--recovery-notice", "b"],
            vec!["--recovery-notice"],
            vec!["--recovery-notice", "--probe-disks"],
            vec!["--recovery-notice", ""],
            vec!["--recovery-manifest", "a", "--recovery-manifest", "b"],
            vec!["--recovery-manifest"],
            vec!["--recovery-manifest", "--recovery-notice", "j"],
            vec!["--recovery-manifest", ""],
        ] {
            assert!(parse(&v).is_err(), "{v:?}");
        }
    }

    #[test]
    fn app_install_cli_repeats_and_conflicts_refused() {
        // Every shape is a usage error (rc2) refused before any
        // install/uninstall is attempted.
        for v in [
            vec!["--app-uninstall", "--dest", "/a", "--dest", "/b"],
            vec![
                "--app-install",
                "--source",
                "/a",
                "--source",
                "/b",
                "--dest",
                "/c",
            ],
            vec!["--app-uninstall", "--dest", "--source"],
            vec!["--app-uninstall", "--dest", ""],
            vec!["--app-uninstall", "--source", "/a", "--dest", "/b"],
            vec!["--app-uninstall", "--dest", "/a", "/DIR=/b"],
            vec!["--app-uninstall", "--dest", "/a", "/TYPE=full"],
            vec!["--app-uninstall", "--dest", "/a", "/LOG=/a.log"],
        ] {
            let args: Vec<String> = v.iter().map(|s| s.to_string()).collect();
            assert_eq!(super::run_app_install_cli(&args), 2, "{v:?}");
        }
        // A valid shape still proceeds (rc1: no manifest there).
        let args: Vec<String> = [
            "--app-uninstall",
            "--dest",
            "/nonexistent-crabby-test",
            "/DRYRUN",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(super::run_app_install_cli(&args), 1);
    }

    #[test]
    fn conflicting_modes_and_gui_flags_refused() {
        for v in [
            vec!["--probe-disks", "--probe-hardware"],
            vec!["--install-manifest", "--preflight"],
            vec!["--probe-disks", "--theme", "dark"],
            vec!["--preflight", "--json"],
            vec!["--sandbox-digest", "abc"],
            vec!["--demo", "--probed"],
            vec!["--first-boot", "--step", "welcome"],
            vec!["--help", "--probe-disks"],
            vec!["--journal-status", "j", "--probe-disks"],
            vec!["--journal-status", "j", "--theme", "dark"],
            vec!["--journal-status", "j", "--json"],
            // --recovery-notice is a standalone print-only
            // mode, conflicting like --journal-status.
            vec!["--recovery-notice", "j", "--journal-status", "k"],
            vec!["--recovery-notice", "j", "--probe-disks"],
            vec!["--recovery-notice", "j", "--theme", "dark"],
            vec!["--recovery-notice", "j", "--render", "o.png"],
            vec!["--recovery-notice", "j", "--recovery-journal", "k"],
            vec!["--recovery-notice", "j", "--json"],
            // --recovery-journal is GUI-only, so print-only
            // modes refuse it like --theme.
            vec!["--journal-status", "j", "--recovery-journal", "k"],
            vec!["--probe-disks", "--recovery-journal", "k"],
            // --recovery-manifest conflicts with every
            // standalone mode except --recovery-notice,
            // mirroring --recovery-journal's rows.
            vec!["--journal-status", "j", "--recovery-manifest", "m"],
            vec!["--probe-disks", "--recovery-manifest", "m"],
            vec!["--dry-run-plan", "--recovery-manifest", "m"],
            vec!["--first-boot-plan", "--recovery-manifest", "m"],
            vec!["--install-manifest", "--recovery-manifest", "m"],
            vec![
                "--recovery-notice",
                "j",
                "--recovery-manifest",
                "m",
                "--json",
            ],
            vec![
                "--recovery-notice",
                "j",
                "--recovery-manifest",
                "m",
                "--theme",
                "dark",
            ],
            vec![
                "--recovery-notice",
                "j",
                "--recovery-manifest",
                "m",
                "--recovery-journal",
                "k",
            ],
        ] {
            assert!(parse(&v).is_err(), "{v:?}");
        }
    }

    #[test]
    fn invoke_manifest_refuses_symlink_and_fifo() {
        let dir =
            std::env::temp_dir().join(format!("crabby-invoke-manifest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("manifest.txt");
        std::fs::write(&real, "sealed\n").unwrap();
        assert_eq!(super::read_invoke_manifest(&real).unwrap(), "sealed\n");
        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(super::read_invoke_manifest(&link).is_err());
            let fifo = dir.join("fifo");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            assert!(super::read_invoke_manifest(&fifo).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_manifest_read_is_bounded_and_verified() {
        let dir =
            std::env::temp_dir().join(format!("crabby-recovery-manifest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A sealed manifest (the --install-manifest render)
        // presents its digest.
        let mut state = super::InstallerState::demo();
        state.erase_acknowledged = true;
        let manifest = crabby_installer::build_manifest(&state).unwrap();
        let good = dir.join("manifest.txt");
        std::fs::write(&good, manifest.render_text()).unwrap();
        assert_eq!(
            super::read_recovery_manifest_digest(good.to_str().unwrap()),
            Ok(manifest.digest_hex.clone())
        );
        // Tampered body: the digest no longer seals it.
        let bad = dir.join("tampered.txt");
        std::fs::write(
            &bad,
            manifest.render_text().replace("erase-disk", "alongside"),
        )
        .unwrap();
        assert!(super::read_recovery_manifest_digest(bad.to_str().unwrap()).is_err());
        // Missing, non-regular, oversized and non-UTF-8
        // presentations all refuse.
        assert!(
            super::read_recovery_manifest_digest(dir.join("missing.txt").to_str().unwrap())
                .is_err()
        );
        assert!(super::read_recovery_manifest_digest(dir.to_str().unwrap()).is_err());
        let big = dir.join("big.txt");
        std::fs::write(
            &big,
            vec![b'x'; (super::RECOVERY_MANIFEST_CAP + 1) as usize],
        )
        .unwrap();
        assert!(super::read_recovery_manifest_digest(big.to_str().unwrap()).is_err());
        let bin = dir.join("bin.txt");
        std::fs::write(&bin, [0xff, 0xfe]).unwrap();
        assert!(super::read_recovery_manifest_digest(bin.to_str().unwrap()).is_err());
        // A symlink to a sealed manifest is refused, never
        // followed; a fifo refuses instead of blocking.
        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&good, &link).unwrap();
            assert!(super::read_recovery_manifest_digest(link.to_str().unwrap()).is_err());
            let fifo = dir.join("fifo");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            assert!(super::read_recovery_manifest_digest(fifo.to_str().unwrap()).is_err());
        }
        // No manifest named is Ok(None), not an error.
        assert_eq!(super::recovery_manifest_digest(None), Ok(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_manifest_refusal_notice_disables_actions() {
        let notice = super::recovery_manifest_refused_notice("boom", None);
        assert_eq!(notice.kind, super::RecoveryKind::CorruptRefused);
        assert!(!notice.resume_enabled);
        assert!(!notice.start_over_enabled);
        assert!(!notice.identity_verified);
        assert!(notice.lines.join("\n").contains("boom"));
    }

    #[test]
    fn launch_recovery_discovery_canonical_by_default() {
        use crabby_installer::journal_placement::JournalSource;
        use std::path::Path;
        let place = super::launch_recovery_placement;
        // GUI launch with nothing configured probes the
        // canonical journal (missing there = no notice, via
        // probe_recovery_path's missing semantics).
        let p = place(None, None, None, false).unwrap().unwrap();
        assert_eq!(p.source, JournalSource::Canonical);
        assert_eq!(
            p.path,
            Path::new("/var/lib/crabby-installer/install-journal.txt")
        );
        // CRABBY_INSTALL_STATE_DIR relocates the canonical
        // journal; explicit flag and CRABBY_INSTALL_JOURNAL
        // still win over it, in that order.
        let p = place(None, None, Some("/state"), false).unwrap().unwrap();
        assert_eq!(p.source, JournalSource::Canonical);
        assert_eq!(p.path, Path::new("/state/install-journal.txt"));
        let p = place(None, Some("/env.journal"), Some("/state"), false)
            .unwrap()
            .unwrap();
        assert_eq!(p.source, JournalSource::Environment);
        assert_eq!(p.path, Path::new("/env.journal"));
        let p = place(
            Some("/explicit.journal"),
            Some("/env.journal"),
            Some("/state"),
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(p.source, JournalSource::Explicit);
        assert_eq!(p.path, Path::new("/explicit.journal"));
        // Selected-but-empty values and a relative/empty
        // state dir are errors, never silent fallbacks.
        assert!(place(Some(""), None, None, false).is_err());
        assert!(place(None, Some(""), None, false).is_err());
        assert!(place(None, None, Some(""), false).is_err());
        assert!(place(None, None, Some("relative/state"), false).is_err());
        // Renders never probe the canonical journal, so
        // screenshots stay deterministic; a named journal is
        // still probed, and a bad state dir is still refused
        // when it would have been selected.
        assert!(place(None, None, None, true).unwrap().is_none());
        assert!(place(None, None, Some("/state"), true).unwrap().is_none());
        let p = place(Some("/explicit.journal"), None, None, true)
            .unwrap()
            .unwrap();
        assert_eq!(p.source, JournalSource::Explicit);
        let p = place(None, Some("/env.journal"), None, true)
            .unwrap()
            .unwrap();
        assert_eq!(p.source, JournalSource::Environment);
        assert!(place(None, None, Some("relative/state"), true).is_err());
        assert!(place(None, Some(""), None, true).is_err());
    }

    #[test]
    fn help_documents_canonical_journal_env() {
        assert!(super::HELP.contains("CRABBY_INSTALL_JOURNAL"));
        assert!(super::HELP.contains("CRABBY_INSTALL_STATE_DIR"));
        assert!(super::HELP.contains("/var/lib/crabby-installer/install-journal.txt"));
        assert!(super::HELP.contains("tmpfs"));
    }
}

const HELP: &str = "\
Crabby Installer — Calamares-style installer prototype + first-boot wizard

Usage: crabby-installer [--theme light|dark|glass] [--step <step>]
                        [--render out.png] [--recovery-journal PATH]
                        (CRABBY_INSTALLER_RENDER_SIZE=<w>x<h> sizes
                        a --render, strict; unset is 1280x820)
                        [--recovery-manifest PATH]
       crabby-installer --first-boot [--fb-step <step>] [--render out.png]
       crabby-installer --dry-run-plan [--json]
       crabby-installer --persistence-plan
       crabby-installer --persistence-status
                        (read-only persistence status probe)
       crabby-installer --check-persistence [persistence.conf]
       crabby-installer --first-boot-plan
       crabby-installer --config-bundle   (generated config + bootloader, dry run)
       crabby-installer --app-install --source PAYLOAD_DIR [--dest DIR]
                        [/VERYSILENT] [/TYPE=full|compact|custom]
                        [/COMPONENTS=core,apps\\terminal,shell]
                        [/TASKS=desktopicon,folderassoc] [/DRYRUN]
       crabby-installer --app-uninstall --dest DIR [/VERYSILENT] [/FORCE] [/DRYRUN]
       crabby-installer --install-manifest [--json]  (digest-sealed plan, dry run)
       crabby-installer --preflight       (why real install refuses, gate by gate)
       crabby-installer --probe-disks [--json]  (read-only disk probe + target verdicts)
       crabby-installer --probe-requirements  (real RAM/firmware/network/power checks)
       crabby-installer --probe-hardware  (PCI storage/network/display driver inventory)
       crabby-installer --journal-status PATH
                        (read-only interrupted-install recovery
                        journal: recorded plan/target/job phases
                        plus recovery verdict; writes nothing)
       crabby-installer --recovery-notice PATH
                        [--recovery-manifest PATH]
                        (read-only recovery notice for an
                        interrupted-install journal: headline,
                        progress and Resume/Start-over verdict,
                        with disk identity re-probed live and,
                        when a manifest is presented, its sealed
                        digest checked against the journal;
                        writes nothing; exit 1 if the journal
                        is corrupt, or the presented manifest
                        cannot be read or verified)
       --recovery-journal PATH (GUI modifier: probe that install
                        journal at launch and show its recovery
                        notice on the Welcome step; notice only,
                        resume execution stays gate-refused.
                        Without it the GUI probes
                        CRABBY_INSTALL_JOURNAL, else the canonical
                        journal below; a missing journal shows
                        no notice, and renders never probe the
                        canonical journal)
       --recovery-manifest PATH (modifier for --recovery-notice
                        and the installer GUI: present the sealed
                        install manifest so its digest can verify
                        the journal identity; an unreadable or
                        unverifiable manifest is refused, never
                        silently ignored)
       crabby-installer --sandbox-image IMG --sandbox-digest HEX
                        (apply sealed demo plan layout to a pre-sized regular
                        file only; inert metadata, devices/symlinks refused)
       crabby-installer --write-install-probe-token TARGET_ROOT TOKEN
                        (write guest install-probe marker into a mounted
                        installed Crabby root; fail-closed validation)
       crabby-installer --invoke-helper validate|execute
                        --manifest FILE --typed-device DEV
                        --approved-digest HEX [--helper PATH]
                        [--audit-log PATH] [--user-password-fd N]
                        [--secret-fd N] [--timeout-secs N]
                        [--no-pkexec] [--dry-run]
                        (GUI-side gate-1 helper invocation via polkit;
                        secrets only on inherited fds, never argv)
       crabby-installer --wizard-run validate|execute
                        --typed-device DEV --approved-digest HEX
                        [--helper PATH] [--no-pkexec] [--dry-run]
                        (wizard-to-helper bridge over the labelled
                        demo state: seal, confirm binding, invoke;
                        --dry-run prints the plan and spawns nothing)
       crabby-installer --a11y-tree [STEP|all] [--probed]
                        (screen-reader/keyboard surface of the wizard
                        as text: roles, labels, focus order, live-region
                        announcements; demo state unless --probed)
       crabby-installer --demo            (labelled demo disks/requirements; default GUI probes this machine read-only, screenshots render demo unless --probed)
       crabby-installer --probed          (force probed state even when rendering)

Steps: welcome location keyboard partitions users summary install finished
First-boot steps: welcome locale appearance defaults privacy updates done
Env: CRABBY_INSTALLER_THEME / _RENDER / _STEP
     CRABBY_INSTALL_JOURNAL (recovery journal path for the GUI
     notice, when --recovery-journal is not given)
     CRABBY_INSTALL_STATE_DIR (canonical journal state dir when
     neither --recovery-journal nor CRABBY_INSTALL_JOURNAL is
     given; default /var/lib/crabby-installer, so the GUI probes
     /var/lib/crabby-installer/install-journal.txt at launch.
     On a live system that state dir is tmpfs-backed and does
     not survive reboot, so a canonical journal there only
     covers interruptions within the live session)

Distro installer: dry-run only, never opens/partitions/formats
or writes a disk. --app-install really installs the suite into
--dest (rollback journal + uninstall manifest; registry/.lnk
plan-only, see docs/INSTALLER_VERIFICATION.md).
";

/// Headless app install/uninstall (app_install engine). Returns
/// the process exit code: 0 ok, 1 install/uninstall failure,
/// 2 usage error (Inno-style: silent failures are still nonzero).
fn run_app_install_cli(args: &[String]) -> i32 {
    use crabby_installer::app_install::{
        install, uninstall, AppManifest, InstallRequest, SilentOptions, TargetOs,
    };
    let uninstall_mode = args
        .first()
        .map(|a| a == "--app-uninstall")
        .unwrap_or(false);
    // Strict parsing, like parse_args_from: a repeated
    // --source/--dest, a flag-shaped or empty value, --source
    // in uninstall mode, or --dest combined with /DIR= are
    // usage errors instead of silently retargeting the
    // install/uninstall by last-wins.
    let mut source: Option<PathBuf> = None;
    let mut dest: Option<PathBuf> = None;
    let mut switches: Vec<String> = Vec::new();
    let mut it = args.iter().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--source" | "--dest" => {
                let slot = if arg == "--source" {
                    &mut source
                } else {
                    &mut dest
                };
                if slot.is_some() {
                    eprintln!("crabby-installer: repeated argument {arg} (try --help)");
                    return 2;
                }
                match it.next() {
                    Some(v) if !v.is_empty() && !v.starts_with('-') => {
                        *slot = Some(PathBuf::from(v));
                    }
                    _ => {
                        eprintln!("crabby-installer: {arg} needs a directory");
                        return 2;
                    }
                }
            }
            other => switches.push(other.to_string()),
        }
    }
    if uninstall_mode && source.is_some() {
        eprintln!("crabby-installer: --source does not apply to --app-uninstall");
        return 2;
    }
    let options = match SilentOptions::parse(&switches) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            return 2;
        }
    };
    if dest.is_some() && options.dir.is_some() {
        eprintln!("crabby-installer: --dest and /DIR= conflict (pick one)");
        return 2;
    }
    if uninstall_mode
        && (options.install_type.is_some()
            || options.components.is_some()
            || !options.tasks.is_empty()
            || options.log.is_some())
    {
        eprintln!(
            "crabby-installer: /TYPE, /COMPONENTS, /TASKS and /LOG do not apply to --app-uninstall"
        );
        return 2;
    }
    let dest = dest.or_else(|| options.dir.clone());
    if uninstall_mode {
        let Some(dest) = dest else {
            eprintln!("crabby-installer: --app-uninstall needs --dest DIR");
            return 2;
        };
        return match uninstall(&dest, options.force, options.dry_run) {
            Ok(report) => {
                if !options.very_silent {
                    println!(
                        "{} {} file(s) from {}",
                        if options.dry_run {
                            "would remove"
                        } else {
                            "removed"
                        },
                        report.removed.len(),
                        dest.display()
                    );
                    for (path, why) in &report.kept {
                        println!("kept {} ({why})", path.display());
                    }
                    for line in &report.planned_reversals {
                        println!("[planned, not applied] reverse: {line}");
                    }
                }
                0
            }
            Err(e) => {
                eprintln!("crabby-installer: uninstall failed: {e}");
                1
            }
        };
    }
    let (Some(source), Some(dest)) = (source, dest) else {
        eprintln!(
            "crabby-installer: --app-install needs --source PAYLOAD_DIR and --dest DIR (or /DIR=)"
        );
        return 2;
    };
    let manifest = match AppManifest::from_catalog(TargetOs::host()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            return 1;
        }
    };
    let mut req = InstallRequest::new(source, dest, options.clone());
    if cfg!(target_os = "linux") {
        if let Some(home) = std::env::var_os("HOME") {
            req.shortcuts_dir = Some(PathBuf::from(home).join(".local/share/applications"));
        }
    }
    match install(&manifest, &req) {
        Ok(report) => {
            if !options.very_silent {
                for line in report.lines() {
                    println!("{line}");
                }
                if let Some(path) = &report.manifest_path {
                    println!("uninstall manifest: {}", path.display());
                }
            }
            0
        }
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            1
        }
    }
}

/// Refuse a render destination that would be written through a symlink:
/// the destination file itself and every existing parent component must
/// be plain (macOS canonical /tmp, /var, /etc links exempt).
fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            Err(_) => break,
        }
        cur = dir.parent();
    }
    Ok(())
}

fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

/// Read the `--invoke-helper` manifest file: O_NOFOLLOW
/// regular file only, hard-capped, UTF-8.
fn read_invoke_manifest(path: &std::path::Path) -> Result<String, String> {
    use crabby_installer::helper::MAX_REQUEST_BYTES;
    use std::io::Read;
    let file = crabby_installer::open_nofollow_regular_file(path)
        .map_err(|e| format!("manifest {}: {e}", path.display()))?;
    let mut text = String::new();
    let n = file
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("manifest {}: {e}", path.display()))?;
    if n > MAX_REQUEST_BYTES {
        return Err(format!("manifest exceeds {MAX_REQUEST_BYTES} bytes"));
    }
    Ok(text)
}

/// GUI-side gate-1 helper invocation (`helper_client`):
/// preflight locally, launch the helper under pkexec, send
/// the sealed request over its one-shot socket, render the
/// verdict. Exit codes: 0 verdict not refused, 1 refused or
/// invocation failed, 2 usage error. `--dry-run` prints the
/// exact argv plan (never any secret) and spawns nothing.
fn run_invoke_helper_cli(args: &[String]) -> i32 {
    use crabby_installer::helper::{HelperRequest, Secret, SecretPresence, MAX_SECRET_BYTES};
    use crabby_installer::helper_client::{
        default_helper_path, invoke, plan_argv, preflight_secrets, HelperInvocation, HelperMode,
    };
    let usage = "usage: crabby-installer --invoke-helper validate|execute --manifest FILE \
                 --typed-device DEV --approved-digest HEX [--helper PATH] \
                 [--audit-log PATH] [--user-password-fd N] [--secret-fd N] \
                 [--timeout-secs N] [--no-pkexec] [--dry-run]";
    let mode = match args.get(1).map(|a| a.as_str()) {
        Some("validate") => HelperMode::Validate,
        Some("execute") => HelperMode::Execute,
        _ => {
            eprintln!("crabby-installer: {usage}");
            return 2;
        }
    };
    let mut manifest: Option<PathBuf> = None;
    let mut typed_device: Option<String> = None;
    let mut approved_digest: Option<String> = None;
    let mut helper: Option<PathBuf> = None;
    let mut audit_log: Option<PathBuf> = None;
    let mut secret_fd: Option<i32> = None;
    let mut user_password_fd: Option<i32> = None;
    let mut timeout_secs: Option<u64> = None;
    let mut no_pkexec = false;
    let mut dry_run = false;
    let mut it = args.iter().skip(2);
    while let Some(arg) = it.next() {
        let mut value = |name: &str| -> Result<String, i32> {
            match it.next() {
                Some(v) if !v.is_empty() && !v.starts_with('-') => Ok(v.clone()),
                _ => {
                    eprintln!("crabby-installer: {name} needs a value");
                    Err(2)
                }
            }
        };
        macro_rules! slot {
            ($slot:expr, $name:expr, $convert:expr) => {{
                if $slot.is_some() {
                    eprintln!("crabby-installer: repeated argument {} (try --help)", $name);
                    return 2;
                }
                match value($name) {
                    Ok(v) => $slot = Some($convert(v)),
                    Err(code) => return code,
                }
            }};
        }
        match arg.as_str() {
            "--manifest" => slot!(manifest, "--manifest", PathBuf::from),
            "--typed-device" => slot!(typed_device, "--typed-device", |v| v),
            "--approved-digest" => slot!(approved_digest, "--approved-digest", |v| v),
            "--helper" => slot!(helper, "--helper", PathBuf::from),
            "--audit-log" => slot!(audit_log, "--audit-log", PathBuf::from),
            "--secret-fd" | "--user-password-fd" => {
                let name = arg.as_str();
                let slot = if name == "--secret-fd" {
                    &mut secret_fd
                } else {
                    &mut user_password_fd
                };
                if slot.is_some() {
                    eprintln!("crabby-installer: repeated argument {name} (try --help)");
                    return 2;
                }
                match value(name) {
                    Ok(v) => match v.parse::<i32>() {
                        Ok(fd) if fd >= 3 => *slot = Some(fd),
                        _ => {
                            eprintln!("crabby-installer: {name} must be an inherited fd >= 3");
                            return 2;
                        }
                    },
                    Err(code) => return code,
                }
            }
            "--timeout-secs" => {
                if timeout_secs.is_some() {
                    eprintln!("crabby-installer: repeated argument --timeout-secs (try --help)");
                    return 2;
                }
                match value("--timeout-secs") {
                    Ok(v) => match v.parse::<u64>() {
                        Ok(n) if (1..=3600).contains(&n) => timeout_secs = Some(n),
                        _ => {
                            eprintln!("crabby-installer: --timeout-secs must be 1..=3600");
                            return 2;
                        }
                    },
                    Err(code) => return code,
                }
            }
            "--no-pkexec" if !no_pkexec => no_pkexec = true,
            "--dry-run" if !dry_run => dry_run = true,
            other => {
                eprintln!("crabby-installer: unknown argument {other:?} (try --help)");
                return 2;
            }
        }
    }
    if secret_fd.is_some() && secret_fd == user_password_fd {
        eprintln!("crabby-installer: --user-password-fd and --secret-fd must be different fds");
        return 2;
    }
    let (Some(manifest), Some(typed_device), Some(approved_digest)) =
        (manifest, typed_device, approved_digest)
    else {
        eprintln!("crabby-installer: {usage}");
        return 2;
    };
    // Bounded nofollow regular-file manifest read: a
    // symlink/fifo/huge manifest must not be followed, hang,
    // or load whole before preflight (single open, no
    // stat-then-open swap window).
    let manifest_text = match read_invoke_manifest(&manifest) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            return 1;
        }
    };
    let request = HelperRequest {
        typed_device,
        approved_digest,
        manifest_text,
    };
    // Two-secret protocol: user password (execute only) and
    // LUKS passphrase (encrypting plans only), each on its own
    // inherited fd, never argv/env. Presence rules are checked
    // by preflight_secrets before any polkit prompt.
    let read_secret = |fd: Option<i32>, name: &str| -> Result<Option<Secret>, i32> {
        match fd {
            None => Ok(None),
            Some(fd) => {
                #[cfg(unix)]
                {
                    use std::io::Read;
                    use std::os::unix::io::FromRawFd;
                    // SAFETY: caller named an inherited fd for
                    // exactly this; we take ownership and read it
                    // bounded, mirroring the helper's own read.
                    let file = unsafe { std::fs::File::from_raw_fd(fd) };
                    let mut bytes = Vec::new();
                    match file
                        .take(MAX_SECRET_BYTES as u64 + 2)
                        .read_to_end(&mut bytes)
                    {
                        Ok(_) => match Secret::from_bytes(bytes) {
                            Ok(s) => Ok(Some(s)),
                            Err(e) => {
                                eprintln!("crabby-installer: {name} fd: {e}");
                                return Err(1);
                            }
                        },
                        Err(e) => {
                            eprintln!("crabby-installer: {name} fd: {e}");
                            return Err(1);
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = fd;
                    eprintln!("crabby-installer: {name} requires Unix");
                    return Err(1);
                }
            }
        }
    };
    let user_password = match read_secret(user_password_fd, "--user-password-fd") {
        Ok(v) => v,
        Err(code) => return code,
    };
    let secret = match read_secret(secret_fd, "--secret-fd") {
        Ok(v) => v,
        Err(code) => return code,
    };
    if let Err(rs) = preflight_secrets(
        &request,
        mode,
        SecretPresence {
            user_password: user_password.is_some(),
            luks_passphrase: secret.is_some(),
        },
    ) {
        for r in &rs {
            eprintln!("refused [{}] {}", r.code, r.message);
        }
        return 1;
    }
    let mut inv = HelperInvocation::new(mode, helper.unwrap_or_else(default_helper_path));
    inv.use_pkexec = !no_pkexec;
    inv.audit_log = audit_log;
    inv.user_password = user_password;
    inv.secret = secret;
    if let Some(n) = timeout_secs {
        inv.timeout = Duration::from_secs(n);
    }
    if dry_run {
        let socket = std::env::temp_dir().join("crabby-helper-<pid>-0/helper.sock");
        println!("would run: {}", plan_argv(&inv, &socket).join(" "));
        println!("preflight: ok (helper not launched)");
        return 0;
    }
    match invoke(&request, inv) {
        Ok(outcome) => {
            for event in &outcome.events {
                let fields: Vec<String> = event
                    .fields
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                println!("event={} {}", event.kind, fields.join(" "));
            }
            println!("verdict: {}", outcome.verdict);
            if outcome.refused() {
                1
            } else {
                0
            }
        }
        Err(e) => {
            eprintln!("crabby-installer: helper invocation failed: {e}");
            1
        }
    }
}

/// Wizard-to-helper bridge (`wizard_run`) over the labelled
/// demo state: seal the plan, bind the typed-device +
/// approved-digest confirmation through the helper's own
/// parser, then validate/execute via the pkexec transport.
/// Exit codes: 0 validated/finished (or dry-run plan), 1
/// refused/failed, 2 usage error. `--dry-run` spawns
/// nothing. Demo state is unprobed, so a real helper run
/// refuses honestly; nothing here writes a disk.
fn run_wizard_run_cli(args: &[String]) -> i32 {
    use crabby_installer::helper_client::{default_helper_path, HelperMode};
    use crabby_installer::model::InstallerState;
    use crabby_installer::wizard_run::{PkexecTransport, RunPhase, WizardRun};
    let usage = "usage: crabby-installer --wizard-run validate|execute \
                 --typed-device DEV --approved-digest HEX \
                 [--helper PATH] [--no-pkexec] [--dry-run]";
    let mode = match args.get(1).map(|a| a.as_str()) {
        Some("validate") => HelperMode::Validate,
        Some("execute") => HelperMode::Execute,
        _ => {
            eprintln!("crabby-installer: {usage}");
            return 2;
        }
    };
    let mut typed_device: Option<String> = None;
    let mut approved_digest: Option<String> = None;
    let mut helper: Option<PathBuf> = None;
    let mut no_pkexec = false;
    let mut dry_run = false;
    let mut it = args.iter().skip(2);
    while let Some(arg) = it.next() {
        let mut value = |name: &str| -> Result<String, i32> {
            match it.next() {
                Some(v) if !v.is_empty() && !v.starts_with('-') => Ok(v.clone()),
                _ => {
                    eprintln!("crabby-installer: {name} needs a value");
                    Err(2)
                }
            }
        };
        macro_rules! slot {
            ($slot:expr, $name:expr, $convert:expr) => {{
                if $slot.is_some() {
                    eprintln!("crabby-installer: repeated argument {} (try --help)", $name);
                    return 2;
                }
                match value($name) {
                    Ok(v) => $slot = Some($convert(v)),
                    Err(code) => return code,
                }
            }};
        }
        match arg.as_str() {
            "--typed-device" => slot!(typed_device, "--typed-device", |v| v),
            "--approved-digest" => slot!(approved_digest, "--approved-digest", |v| v),
            "--helper" => slot!(helper, "--helper", PathBuf::from),
            "--no-pkexec" if !no_pkexec => no_pkexec = true,
            "--dry-run" if !dry_run => dry_run = true,
            other => {
                eprintln!("crabby-installer: unknown argument {other:?} (try --help)");
                return 2;
            }
        }
    }
    let (Some(typed_device), Some(approved_digest)) = (typed_device, approved_digest) else {
        eprintln!("crabby-installer: {usage}");
        return 2;
    };
    let mut state = InstallerState::demo();
    state.erase_acknowledged = true;
    let mut run = match WizardRun::prepare(&state) {
        Ok(run) => {
            clear_captured_password(&mut state);
            run
        }
        Err(errors) => {
            eprintln!("crabby-installer: plan invalid: {}", errors.join("; "));
            return 1;
        }
    };
    println!("wizard run over labelled demo state (unprobed; helper refuses honestly)");
    if let Err(refusals) = run.confirm(&typed_device, &approved_digest) {
        for r in &refusals {
            println!("refused [{}] {}", r.code, r.message);
        }
        return 1;
    }
    for line in run.summary_lines() {
        println!("{line}");
    }
    if dry_run {
        println!(
            "dry run: would invoke helper {} ({}){}; nothing spawned",
            helper.clone().unwrap_or_else(default_helper_path).display(),
            mode.flag(),
            if no_pkexec { "" } else { " via pkexec" }
        );
        return 0;
    }
    let mut transport = PkexecTransport::new(helper.unwrap_or_else(default_helper_path));
    transport.use_pkexec = !no_pkexec;
    let result = match mode {
        HelperMode::Validate => run.run_validate(&mut transport),
        HelperMode::Execute => run.run_execute(&mut transport, None),
    };
    for line in run.log() {
        println!("{line}");
    }
    for line in run.summary_lines() {
        println!("{line}");
    }
    match (result, run.phase()) {
        (Ok(()), RunPhase::Ready { validated: true }) => 0,
        (Ok(()), RunPhase::Finished { .. }) => 0,
        _ => 1,
    }
}

/// Screen-reader/keyboard surface of the wizard as text
/// (`a11y` module): roles, labels, focus order and
/// live-region announcements per step. Demo state by
/// default (labelled); `--probed` dumps the read-only
/// probed state instead. Exit codes: 0 ok, 2 usage error.
/// Nothing is spawned, written or probed destructively.
fn run_a11y_tree_cli(args: &[String]) -> i32 {
    use crabby_installer::a11y::{install_a11y, step_a11y};
    use crabby_installer::model::{InstallerState, Step};
    use crabby_installer::wizard_run::WizardRun;
    let usage = "usage: crabby-installer --a11y-tree [welcome|location|keyboard|\
                 partitions|users|summary|install|finished|all] [--probed]";
    let mut step: Option<Option<Step>> = None; // None=all
    let mut probed = false;
    for arg in args.iter().skip(1) {
        match arg.as_str() {
            "--probed" if !probed => probed = true,
            "all" if step.is_none() => step = Some(None),
            name if step.is_none() && !name.starts_with('-') => match Step::from_name(name) {
                Some(s) => step = Some(Some(s)),
                None => {
                    eprintln!("crabby-installer: unknown step {name:?}\n{usage}");
                    return 2;
                }
            },
            other => {
                eprintln!("crabby-installer: unknown or repeated argument {other:?}\n{usage}");
                return 2;
            }
        }
    }
    let mut state = if probed {
        crabby_installer::probe::probed_state()
    } else {
        InstallerState::demo()
    };
    state.erase_acknowledged = true;
    println!("accessibility tree over {} state", state.data_source);
    let steps: Vec<Step> = match step {
        Some(Some(s)) => vec![s],
        _ => Step::ALL.to_vec(),
    };
    for s in steps {
        if s == Step::Install {
            // The rendered Install step's real surface comes
            // from the run view; seal (never dispatch) to get it.
            match WizardRun::prepare(&state) {
                Ok(run) => {
                    clear_captured_password(&mut state);
                    print!("{}", install_a11y(&run.install_step_view()).to_text());
                }
                Err(errors) => {
                    print!("{}", step_a11y(&state, s).to_text());
                    for e in &errors {
                        println!("  announce[assertive]: plan cannot be sealed: {e}");
                    }
                }
            }
        } else {
            print!("{}", step_a11y(&state, s).to_text());
        }
    }
    0
}

/// Read-only interrupted-install recovery journal status
/// (`install_journal` module): load the journal at `path`,
/// print what it records, and classify recovery from those
/// recorded facts alone. Nothing is written, probed or
/// resumed; a load error leaves the file untouched.
/// Exit codes: 0 journal read (whatever the verdict),
/// 1 load failure. Usage errors never reach here — the
/// strict parser refuses them with rc2 in `main`.
fn run_journal_status_cli(path: &str) -> i32 {
    use crabby_installer::install_journal::{
        classify, verdict_summary, InstallJournal, RecoveryFacts,
    };
    let journal = match InstallJournal::load(std::path::Path::new(path)) {
        Ok(journal) => journal,
        Err(e) => {
            eprintln!("crabby-installer: cannot read install journal {path}: {e}");
            return 1;
        }
    };
    println!("manifest digest: {}", journal.manifest_digest);
    println!("disk device: {}", journal.disk_device);
    if journal.disk_serial.is_empty() {
        println!("disk serial: unprobed");
    } else {
        println!("disk serial: {}", journal.disk_serial);
    }
    println!("mode: {}", journal.mode);
    println!("journal phase: {:?}", journal.phase);
    for (i, job) in journal.jobs.iter().enumerate() {
        println!(
            "job {i} {} destructive={} phase={:?}",
            job.module, job.destructive, job.phase
        );
    }
    if let Some(code) = &journal.failure_code {
        println!("failure_code: {code}");
    }
    // This mode does not re-probe the target, so it must not
    // present an unprobed identity as a mismatch: when the
    // journal sealed a serial, classify against that recorded
    // value (labelled as trusted, not re-probed) so the
    // verdict reflects recorded progress. A real recovery
    // flow re-probes and passes the probed serial instead;
    // a mismatch there refuses (see docs/DISTRO_HELPER.md).
    let disk_serial = if journal.disk_serial.is_empty() {
        None
    } else {
        println!("identity: not re-probed (journal values trusted for classification)");
        Some(journal.disk_serial.clone())
    };
    let verdict = classify(
        &journal,
        &RecoveryFacts {
            manifest_digest: None,
            disk_serial,
            target_present: true,
            target_ambiguous: false,
        },
    );
    println!("verdict: {}", verdict_summary(&verdict));
    0
}

/// Cap for a presented recovery manifest, matching the
/// crate's 1 MiB bookkeeping-text cap (`MAX_TEXT_FILE_BYTES`
/// in lib.rs, which is crate-private, so the bin restates
/// it): a sealed manifest is a few KiB of canonical text,
/// and anything larger is not a file this crate wrote.
const RECOVERY_MANIFEST_CAP: u64 = 1_048_576;

/// Read the operator-presented recovery manifest at `path`
/// and return the digest that seals it. The read is a
/// bounded regular-file read: a symlink, fifo or other
/// non-regular file is refused (never followed or blocked
/// on), oversize is proven by reading cap+1 bytes rather
/// than trusting metadata, and the text must verify via
/// [`rendered_digest`] — `None` there means the digest
/// line does not seal the body, so the presented manifest
/// proves nothing about identity and is refused rather
/// than silently ignored.
fn read_recovery_manifest_digest(path: &str) -> Result<String, String> {
    use std::io::Read;
    let path = std::path::Path::new(path);
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() || !md.is_file() => {
            return Err(format!(
                "{} is not a regular file; refusing symlinked/non-regular manifest",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK so a fifo swapped in after the stat
        // cannot block the open; O_NOFOLLOW so a symlink
        // swapped in after the stat is refused by the open
        // itself, not followed.
        #[cfg(target_os = "linux")]
        const FLAGS: i32 = 0o4000 | 0o400000;
        #[cfg(not(target_os = "linux"))]
        const FLAGS: i32 = 0x0004 | 0x0100;
        opts.custom_flags(FLAGS);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .is_file()
    {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut buf = Vec::new();
    file.take(RECOVERY_MANIFEST_CAP + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if buf.len() as u64 > RECOVERY_MANIFEST_CAP {
        return Err(format!(
            "{} is larger than {RECOVERY_MANIFEST_CAP} bytes; refusing",
            path.display()
        ));
    }
    let text =
        String::from_utf8(buf).map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    rendered_digest(&text).ok_or_else(|| {
        format!(
            "{}: digest does not seal the manifest body; presented manifest              could not be verified",
            path.display()
        )
    })
}

/// Resolve the `--recovery-manifest` modifier to the digest
/// it presents: `Ok(None)` when the operator named no
/// manifest (identity then rests on the live disk re-probe
/// alone), `Err` when they named one that cannot be read
/// or verified — never a silent downgrade to unverified,
/// which could hide an identity failure.
fn recovery_manifest_digest(path: Option<&str>) -> Result<Option<String>, String> {
    match path {
        None => Ok(None),
        Some(path) => read_recovery_manifest_digest(path).map(Some),
    }
}

/// Live disks for the recovery identity re-probe, via the
/// same read-only probe `--probe-disks` reports. An
/// unavailable probe yields an empty vec, which the
/// re-probe treats as target-not-present, never as a match.
fn live_disks() -> Vec<crabby_installer::model::Disk> {
    crabby_installer::probe::probe_live_system()
        .disks
        .into_iter()
        .map(|probed| probed.disk)
        .collect()
}

/// Corrupt-style refusal notice for a presented recovery
/// manifest that could not be read or verified at GUI
/// launch. The operator explicitly named the manifest, so
/// its failure must surface on the Welcome banner with
/// resume and start-over disabled — falling back to the
/// unverified probe would hide exactly the identity
/// failure the manifest was presented to check. The
/// journal's own unverified notice lines are appended when
/// there is one, so no recorded state is hidden either.
fn recovery_manifest_refused_notice(
    error: &str,
    journal_notice: Option<RecoveryNotice>,
) -> RecoveryNotice {
    let mut lines = vec![
        format!("The presented recovery manifest could not be verified: {error}"),
        "An explicitly presented manifest is never silently ignored; it may          be the identity check that would refuse a swapped disk."
            .to_string(),
        "Resume and start-over stay disabled until a human inspects the manifest."
            .to_string(),
    ];
    if let Some(notice) = journal_notice {
        lines.push(format!(
            "Journal notice (identity unverified): {}",
            notice.headline
        ));
        lines.extend(notice.lines);
    } else {
        lines.push(
            "This notice only reports the recorded journal state; nothing has been run."
                .to_string(),
        );
    }
    RecoveryNotice {
        kind: RecoveryKind::CorruptRefused,
        headline: "Presented recovery manifest is unverifiable; recovery refused".to_string(),
        lines,
        resume_enabled: false,
        start_over_enabled: false,
        jobs_done: 0,
        jobs_total: 0,
        resume_module: None,
        identity_verified: false,
    }
}

/// Read-only recovery notice for the install journal at
/// `path` (`recovery_surface` module): print the same
/// notice the Welcome banner shows, one line per line,
/// with disk identity re-probed live and, when
/// `manifest` names a presented sealed manifest, its
/// digest checked against the journal. Nothing is
/// written or resumed. Exit codes: 0 no journal there
/// (nothing to recover) or a notice was printed, 1 the
/// journal is corrupt and recovery is refused, or the
/// presented manifest could not be read or verified (no
/// notice is printed then — the operator named it, and
/// silently ignoring it could hide an identity failure).
/// Usage errors never reach here — the strict parser
/// refuses them with rc2 in `main`.
fn run_recovery_notice_cli(path: &str, manifest: Option<&str>) -> i32 {
    let digest = match recovery_manifest_digest(manifest) {
        Ok(digest) => digest,
        Err(e) => {
            eprintln!("crabby-installer: recovery-manifest: {e}");
            return 1;
        }
    };
    match probe_recovery_path_reprobed(std::path::Path::new(path), &live_disks(), digest) {
        None => {
            println!("no install journal at {path}; nothing to recover");
            0
        }
        Some(notice) => {
            for line in notice_lines(&notice) {
                println!("{line}");
            }
            if notice.kind == RecoveryKind::CorruptRefused {
                1
            } else {
                0
            }
        }
    }
}

/// Which install journal the GUI probes at launch
/// (`journal_placement` discovery): an explicit
/// `--recovery-journal` wins, then `CRABBY_INSTALL_JOURNAL`,
/// then the canonical journal under `CRABBY_INSTALL_STATE_DIR`
/// (default `/var/lib/crabby-installer/install-journal.txt`).
/// A selected-but-empty value, or a relative/empty state dir,
/// is an error rather than a silent fallback, exactly as the
/// old explicit/environment resolution behaved.
///
/// Renders stay deterministic: when rendering and no journal
/// was named explicitly or by environment, the canonical
/// journal is not probed at all (`Ok(None)`), so a screenshot
/// never depends on whatever `/var/lib` happens to hold. The
/// state-dir value is still validated in that case, so a
/// misconfiguration is not silently hidden by a render.
fn launch_recovery_placement(
    explicit: Option<&str>,
    env_journal: Option<&str>,
    env_state_dir: Option<&str>,
    rendering: bool,
) -> Result<Option<JournalPlacement>, String> {
    if rendering && explicit.is_none() && env_journal.is_none() {
        canonical_journal_path(env_state_dir)?;
        return Ok(None);
    }
    discover_journal_path(explicit, env_journal, env_state_dir).map(Some)
}

/// `CRABBY_INSTALLER_THEME` validation: an invalid value is a
/// usage error (rc2), exactly like an invalid `--theme`, never
/// silently ignored in favour of the default.
/// Environment value, refusing non-UTF-8 instead of silently
/// treating it as unset (`env::var(..).ok()` did exactly
/// that, while an invalid UTF-8 value was rc2).
fn env_utf8(name: &str) -> Result<Option<String>, String> {
    match std::env::var_os(name) {
        None => Ok(None),
        Some(v) => v
            .into_string()
            .map(Some)
            .map_err(|_| format!("{name} is not valid UTF-8")),
    }
}

fn env_theme(value: Option<String>) -> Result<Option<ThemeKind>, String> {
    match value {
        None => Ok(None),
        Some(v) => chrome::theme_from_str(&v)
            .map(Some)
            .ok_or_else(|| format!("unknown CRABBY_INSTALLER_THEME {v:?} (light|dark|glass)")),
    }
}

/// `CRABBY_INSTALLER_STEP` validation, same strictness as
/// `--step`: unknown values are rc2, not a silent Welcome.
fn env_step(value: Option<String>) -> Result<Option<Step>, String> {
    match value {
        None => Ok(None),
        Some(v) => Step::from_name(&v)
            .map(Some)
            .ok_or_else(|| format!("unknown CRABBY_INSTALLER_STEP {v:?}")),
    }
}

fn main() {
    let raw = match utf8_args(std::env::args_os().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            std::process::exit(2);
        }
    };
    if matches!(
        raw.first().map(|a| a.as_str()),
        Some("--app-install" | "--app-uninstall")
    ) {
        std::process::exit(run_app_install_cli(&raw));
    }
    if raw.first().map(|a| a.as_str()) == Some("--invoke-helper") {
        std::process::exit(run_invoke_helper_cli(&raw));
    }
    if raw.first().map(|a| a.as_str()) == Some("--wizard-run") {
        std::process::exit(run_wizard_run_cli(&raw));
    }
    if raw.first().map(|a| a.as_str()) == Some("--a11y-tree") {
        std::process::exit(run_a11y_tree_cli(&raw));
    }
    platform::enable_dpi_awareness();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            std::process::exit(2);
        }
    };
    if args.help {
        print!("{HELP}");
        return;
    }
    if let Some(path) = &args.journal_status {
        std::process::exit(run_journal_status_cli(path));
    }
    if let Some(path) = &args.recovery_notice {
        std::process::exit(run_recovery_notice_cli(
            path,
            args.recovery_manifest.as_deref(),
        ));
    }
    if args.dry_run_plan {
        let mut state = InstallerState::demo();
        state.erase_acknowledged = true;
        match state.build_plan() {
            Ok(plan) => {
                if args.json {
                    print!("{}", plan.to_json(&state));
                } else {
                    for (k, v) in state.summary_lines() {
                        println!("{k}: {v}");
                    }
                    println!();
                    for line in plan.dry_run_log() {
                        println!("{line}");
                    }
                }
            }
            Err(errors) => {
                eprintln!("plan invalid: {}", errors.join("; "));
                std::process::exit(1);
            }
        }
        return;
    }
    if args.persistence_plan {
        let plan = PersistencePlan::default();
        println!("Live persistence enable plan (dry run, design: packaging/distro/PERSISTENCE.md)");
        println!(
            "device: {}  size: {} GiB  encryption: {}",
            plan.device,
            plan.size_gib,
            plan.encryption.label()
        );
        println!("scope: {}", plan.scope.label());
        println!("persistence.conf: {:?}", plan.persistence_conf().trim());
        for step in plan.luks_dry_run_steps() {
            println!("  luks dry-run: {step}");
        }
        println!("persistent boot params: {}", plan.boot_params());
        println!(
            "default boot params:    {}",
            crabby_installer::persistence::default_boot_params()
        );
        for (i, step) in plan.setup_steps().iter().enumerate() {
            println!("  {}. {step}", i + 1);
        }
        println!("execute: {}", plan.execute_real().unwrap_err());
        return;
    }
    if args.persistence_status {
        // Read-only probe: cmdline + mounts + label presence.
        // Never mounts, unlocks or writes anything.
        // A failed fact read is unknown/inconsistent with a
        // nonzero exit, never empty-facts "not active" rc0.
        let cmdline =
            crabby_installer::read_kernel_text(std::path::Path::new("/proc/cmdline"), 256 * 1024);
        let mounts = crabby_installer::read_kernel_text(
            std::path::Path::new("/proc/mounts"),
            4 * 1024 * 1024,
        );
        let label_present = std::path::Path::new("/dev/disk/by-label/persistence").exists();
        let status = status_from_reads(cmdline, mounts, label_present);
        println!("{}", status.render());
        if matches!(
            status,
            crabby_installer::persistence::PersistenceStatus::Inconsistent(_)
        ) {
            std::process::exit(1);
        }
        return;
    }
    if let Some(file) = &args.check_persistence {
        let (text, source) = match file {
            Some(path) => match read_conf_file(std::path::Path::new(path)) {
                Ok(t) => (t, path.clone()),
                Err(e) => {
                    eprintln!("crabby-installer: cannot read {path}: {e}");
                    std::process::exit(2);
                }
            },
            None => (TEMPLATE_CONF.to_string(), "design template".to_string()),
        };
        let problems = check_conf(&text);
        if problems.is_empty() {
            println!("persistence.conf OK ({source}): home-only union");
        } else {
            for problem in &problems {
                println!("FAIL: {problem}");
            }
            std::process::exit(1);
        }
        return;
    }
    if args.config_bundle {
        let mut state = InstallerState::demo();
        state.erase_acknowledged = true;
        match crabby_installer::build_config_bundle(&state) {
            Ok(bundle) => print!("{}", bundle.render_manifest()),
            Err(report) => {
                for issue in report.errors() {
                    eprintln!("ERROR [{}] {}", issue.code, issue.message);
                }
                std::process::exit(1);
            }
        }
        return;
    }
    if args.install_manifest || args.preflight {
        let mut state = InstallerState::demo();
        state.erase_acknowledged = true;
        match crabby_installer::build_manifest(&state) {
            Ok(manifest) => {
                if args.preflight {
                    println!(
                        "Preflight for {} (manifest sha256:{}...): real installation REFUSED",
                        manifest.disk_device,
                        manifest.short_digest()
                    );
                    for refusal in crabby_installer::evaluate_preflight(
                        &manifest,
                        &crabby_installer::PreflightFacts::default(),
                    ) {
                        println!("  [{}] {}", refusal.code, refusal.message);
                    }
                } else if args.json {
                    print!("{}", manifest.render_json());
                } else {
                    print!("{}", manifest.render_text());
                }
            }
            Err(errors) => {
                for e in &errors {
                    eprintln!("ERROR {e}");
                }
                std::process::exit(1);
            }
        }
        return;
    }
    if args.probe_disks {
        let result = crabby_installer::probe::probe_live_system();
        if args.json {
            print!("{}", crabby_installer::probe::render_json(&result));
        } else {
            print!("{}", crabby_installer::probe::render_report(&result));
        }
        return;
    }
    if args.probe_requirements {
        let (req, notes) = crabby_installer::probe::probe_requirements();
        for (label, ok, detail) in req.checks() {
            println!("{} {label}: {detail}", if ok { "OK  " } else { "FAIL" });
        }
        for note in notes {
            println!("note: {note}");
        }
        println!(
            "hard gates: {}",
            if req.hard_gates_ok() { "pass" } else { "FAIL" }
        );
        return;
    }
    if args.probe_hardware {
        let report = crabby_installer::hardware::probe_hardware();
        print!("{}", crabby_installer::hardware::render_report(&report));
        return;
    }
    if let Some(image) = &args.sandbox_image {
        let mut state = InstallerState::demo();
        state.erase_acknowledged = true;
        let Some(digest) = &args.sandbox_digest else {
            eprintln!(
                "crabby-installer: --sandbox-image needs --sandbox-digest HEX \
                 (the approved manifest digest; see --install-manifest)"
            );
            std::process::exit(2);
        };
        match crabby_installer::sandbox::execute_sandbox(
            &state,
            digest,
            std::path::Path::new(image),
        ) {
            Ok(report) => print!("{}", report.render()),
            Err(refusals) => {
                eprintln!("sandbox refused ({} gate(s)):", refusals.len());
                for r in &refusals {
                    eprintln!("  [{}] {}", r.code, r.message);
                }
                std::process::exit(1);
            }
        }
        return;
    }
    if let (Some(root), Some(token)) = (&args.install_probe_root, &args.install_probe_token) {
        match crabby_installer::installprobe::write_install_probe_token(
            std::path::Path::new(root),
            token,
        ) {
            Ok(marker) => println!("install-probe marker written: {}", marker.display()),
            Err(reason) => {
                eprintln!("install-probe marker refused: {reason}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.first_boot_plan {
        let fb = FirstBootState::default();
        for line in fb.apply_plan() {
            println!("- {line}");
        }
        println!("\n{}", fb.settings_toml());
        return;
    }

    let env_theme = match env_utf8("CRABBY_INSTALLER_THEME").and_then(env_theme) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            std::process::exit(2);
        }
    };
    let env_step = match env_utf8("CRABBY_INSTALLER_STEP").and_then(env_step) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            std::process::exit(2);
        }
    };
    if env_step.is_some() && args.first_boot {
        eprintln!(
            "crabby-installer: CRABBY_INSTALLER_STEP is the installer wizard; \
             use --fb-step with --first-boot"
        );
        std::process::exit(2);
    }
    let kind = args.theme.or(env_theme).unwrap_or(ThemeKind::Light);
    let mode = if args.first_boot {
        GuiMode::FirstBoot
    } else {
        GuiMode::Installer
    };
    // GUI default: probed state. Screenshot renders stay on
    // labelled demo data for determinism unless --probed.
    let rendering = args.render.is_some() || std::env::var_os("CRABBY_INSTALLER_RENDER").is_some();
    let state = if args.demo || (rendering && !args.probed) {
        InstallerState::demo()
    } else {
        crabby_installer::probe::probed_state()
    };
    let mut app = App::new(kind, mode, state);
    // Demo mutation (auto erase-ack, demo seal+confirm) is a
    // screenshot-render affordance over demo data only.
    app.demo_render = rendering && !args.probed;
    // Recovery notice: probe the discovered install journal
    // (flag beats CRABBY_INSTALL_JOURNAL beats the canonical
    // state-dir journal) once at launch so the Welcome step
    // can banner an interrupted install, with disk identity
    // re-probed live and the digest of a presented
    // --recovery-manifest checked against the journal, so
    // the banner can show verified identity or a swapped-disk
    // mismatch. Installer mode only; first-boot never shows
    // it, and renders never probe the canonical journal
    // (deterministic screenshots). A misconfigured path is a
    // usage error (rc2), a missing journal simply means
    // nothing to recover, and a presented manifest that
    // cannot be read or verified surfaces as a corrupt-style
    // refusal notice (never a silent fallback).
    if mode == GuiMode::Installer {
        let (env_journal, env_state_dir) = match (env_utf8(JOURNAL_ENV), env_utf8(STATE_DIR_ENV)) {
            (Ok(j), Ok(s)) => (j, s),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("crabby-installer: {e}");
                std::process::exit(2);
            }
        };
        match launch_recovery_placement(
            args.recovery_journal.as_deref(),
            env_journal.as_deref(),
            env_state_dir.as_deref(),
            rendering,
        ) {
            Ok(placement) => match recovery_manifest_digest(args.recovery_manifest.as_deref()) {
                Ok(digest) => {
                    if let Some(placement) = &placement {
                        app.recovery =
                            probe_recovery_path_reprobed(&placement.path, &live_disks(), digest);
                    }
                }
                Err(e) => {
                    eprintln!("crabby-installer: recovery-manifest: {e}");
                    let journal_notice = placement
                        .as_ref()
                        .and_then(|placement| probe_recovery_path(&placement.path));
                    app.recovery = Some(recovery_manifest_refused_notice(&e, journal_notice));
                }
            },
            Err(e) => {
                eprintln!("crabby-installer: {e}");
                std::process::exit(2);
            }
        }
    }
    if let Some(step) = args.step.or(env_step) {
        app.state.step = step;
        // A step jump is navigation, not consent: only a demo
        // screenshot render pre-ticks the erase acknowledgement
        // / seals the demo plan so the rendered step shows its
        // populated state. Interactive (probed or demo) and
        // probed renders keep the acknowledgement unticked and
        // no plan sealed.
        if app.demo_render && step == Step::Summary {
            app.state.erase_acknowledged = true;
        }
        if step == Step::Install {
            app.ensure_wizard_demo();
        }
    }
    if let Some(step) = args.fb_step {
        app.fb.step = step;
    }
    // Sync first-boot theme choice with the window theme.
    app.fb.theme = match kind {
        ThemeKind::Light => ThemeChoice::Light,
        ThemeKind::Dark => ThemeChoice::Dark,
        ThemeKind::Glass => ThemeChoice::Glass,
    };
    let text = Text::load();
    let render = match args.render.clone() {
        Some(p) => Some(p),
        None => match env_utf8("CRABBY_INSTALLER_RENDER") {
            Ok(v) => v,
            Err(e) => {
                eprintln!("crabby-installer: {e}");
                std::process::exit(2);
            }
        },
    };
    if let Some(path) = render {
        // Logical render size (strict env parse, refused
        // rather than guessed; mirrors Clipboard/Backup).
        // Non-UTF-8 is refused too, like the other env vars.
        let (w, h) = match env_utf8("CRABBY_INSTALLER_RENDER_SIZE") {
            Ok(Some(v)) => match parse_render_size(&v) {
                Some(size) => size,
                None => {
                    eprintln!(
                        "crabby-installer: CRABBY_INSTALLER_RENDER_SIZE must be <w>x<h> (640-5120 x 480-2880), got {v:?}"
                    );
                    std::process::exit(2);
                }
            },
            Ok(None) => (1280u32, 820u32),
            Err(e) => {
                eprintln!("crabby-installer: {e}");
                std::process::exit(2);
            }
        };
        let mut fb = Framebuffer::new(w, h);
        draw(&mut app, &text, &mut fb, w as f32, h as f32, 1.0);
        let png = encode_png_argb(fb.pixels(), w, h);
        if let Err(e) = write_render_png(&path, &png) {
            eprintln!("crabby-installer: {e}");
            std::process::exit(2);
        }
        println!("rendered {path} ({w}x{h})");
        return;
    }

    let config = WindowConfig {
        title: match mode {
            GuiMode::Installer => "Install Crabby Linux (prototype)".into(),
            GuiMode::FirstBoot => "Welcome to Crabby Linux".into(),
        },
        width: 1180,
        height: 780,
    };
    let mut window = match create_window(&config) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("crabby-installer: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut dirty = true;
    loop {
        // Draw before waiting so the first frame (and the
        // focus model synced from its hit regions) exists
        // before the first key or click arrives.
        app.tick();
        if app.mode == GuiMode::Installer && app.state.step == Step::Install {
            dirty = true;
        }
        if dirty {
            let scale = window.scale_factor();
            let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
            let mut fb = Framebuffer::new(pw.max(1), ph.max(1));
            draw(&mut app, &text, &mut fb, w as f32, h as f32, scale);
            window.present(fb.pixels(), pw, ph);
            dirty = false;
        }
        let installing = app.mode == GuiMode::Installer && app.state.step == Step::Install;
        match window.next_event(Duration::from_millis(if installing { 90 } else { 250 })) {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
                dirty = true;
            }
            Some(Event::MouseMove { x, y, .. }) => {
                app.hover = Point::new(x as f32, y as f32);
                dirty = true;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => {
                app.click(Point::new(x as f32, y as f32));
                dirty = true;
            }
            Some(Event::Text(s)) => {
                app.text_input(&s);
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
    }
}

#[cfg(test)]
mod ui_overhaul_tests {
    use super::*;

    #[test]
    fn render_size_parse_is_strict() {
        assert_eq!(parse_render_size("1280x800"), Some((1280, 800)));
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("640x480"), Some((640, 480)));
        assert_eq!(parse_render_size("5120x2880"), Some((5120, 2880)));
        for junk in [
            "",
            "junk",
            "1280",
            "1280x",
            "x800",
            "1280x800x1",
            "1280X800",
            " 1280x800",
            "1280x800 ",
            "+1280x800",
            "-1280x800",
            "01280x800",
            "1280x0800",
            "639x800",
            "1280x479",
            "5121x800",
            "1280x2881",
            "99999999999999999999x800",
        ] {
            assert_eq!(parse_render_size(junk), None, "{junk:?}");
        }
    }

    #[test]
    fn palette_tokens_come_from_shared_app_palette() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let ap = app_palette(kind);
            let pal = installer_palette(kind);
            assert_eq!(pal, Pal::from_app_palette(&ap, &chrome::palette(kind)));
            assert_eq!(pal.chrome, ap.chrome);
            assert_eq!(pal.chrome_bottom, ap.chrome_bottom);
            assert_eq!(pal.sidebar, ap.sidebar);
            assert_eq!(pal.bg_top, ap.bg_top);
            assert_eq!(pal.bg_bottom, ap.bg_bottom);
            assert_eq!(pal.ink, ap.ink);
            assert_eq!(pal.muted, ap.muted);
            assert_eq!(pal.border, ap.line);
            assert_eq!(pal.accent, ap.accent);
            assert_eq!(pal.on_accent, ap.on_accent);
            assert_eq!(pal.info, ap.teal);
            assert_eq!(pal.selected, ap.teal_soft);
            assert_eq!(pal.card_sel, ap.teal_soft);
        }
    }

    #[test]
    fn theme_segmented_geometry_fits_header() {
        for w in [640.0, 800.0, 1280.0, 1366.0, 2560.0] {
            let segs = theme_segment_rects(w);
            for r in segs {
                assert!(r.x() >= 0.0 && r.right() <= w, "{w}: {r:?}");
                assert!(r.y() >= 0.0 && r.bottom() <= HEADER_H, "{w}: {r:?}");
            }
            // Flush, ordered, non-overlapping.
            assert_eq!(segs[0].right(), segs[1].x());
            assert_eq!(segs[1].right(), segs[2].x());
        }
    }

    #[test]
    fn theme_segmented_hits_first_with_radio_semantics() {
        let text = Text::load();
        for (kind, active_id) in [
            (ThemeKind::Light, "theme:light"),
            (ThemeKind::Dark, "theme:dark"),
            (ThemeKind::Glass, "theme:glass"),
        ] {
            let mut app = App::new(kind, GuiMode::Installer, InstallerState::demo());
            let mut fb = Framebuffer::new(1280, 800);
            draw(&mut app, &text, &mut fb, 1280.0, 800.0, 1.0);
            let entries: Vec<_> = app.hits.entries().collect();
            let ids: Vec<&str> = entries.iter().map(|(_, id, _)| *id).collect();
            assert_eq!(&ids[..3], ["theme:light", "theme:dark", "theme:glass"]);
            let segs = theme_segment_rects(1280.0);
            for (i, (r, id, meta)) in entries[..3].iter().enumerate() {
                assert_eq!(*r, segs[i], "{id} rect is the geometry rect");
                assert_eq!(meta.role, ui::Role::RadioButton, "{id}");
                assert_eq!(meta.group.as_deref(), Some("Theme"), "{id}");
                assert_eq!(meta.selected, *id == active_id, "{id}");
                assert_eq!(meta.checked, *id == active_id, "{id}");
                assert!(!meta.disabled, "{id}");
            }
            assert_eq!(entries[0].2.label, "Light theme");
            assert_eq!(entries[1].2.label, "Dark theme");
            assert_eq!(entries[2].2.label, "Glass theme");
        }
    }

    #[test]
    fn theme_activation_syncs_firstboot_choice() {
        let mut app = App::new(ThemeKind::Light, GuiMode::FirstBoot, InstallerState::demo());
        app.activate("theme:glass");
        assert_eq!(app.kind, ThemeKind::Glass);
        assert_eq!(app.fb.theme, ThemeChoice::Glass);
        app.activate("theme:dark");
        assert_eq!(app.kind, ThemeKind::Dark);
        assert_eq!(app.fb.theme, ThemeChoice::Dark);
    }

    #[test]
    fn layout_fits_supported_and_small_sizes() {
        for (w, h) in [
            (1280.0, 800.0),
            (2560.0, 1440.0),
            (1366.0, 768.0),
            (800.0, 600.0),
            (640.0, 480.0),
        ] {
            let (side, card) = layout(w, h);
            assert!(side.x() >= 0.0 && card.right() <= w, "{w}x{h}");
            assert!(side.y() >= HEADER_H && card.bottom() <= h - 36.0, "{w}x{h}");
            assert!(
                side.width() > 0.0 && card.width() >= 300.0,
                "{w}x{h}: {card:?}"
            );
            assert!(side.right() < card.x(), "{w}x{h}");
        }
        // Wide windows cap and centre instead of stretching.
        let (side, card) = layout(2560.0, 1440.0);
        assert!(side.x() > 300.0 && card.right() < 2260.0);
        assert_eq!(side.width(), 264.0);
        // Reference size keeps the established sidebar width.
        assert_eq!(layout(1280.0, 800.0).0.width(), 232.0);
    }
}

#[cfg(test)]
mod keyboard_nav_tests {
    use super::*;

    fn frame(app: &mut App, text: &Text) {
        let mut fb = Framebuffer::new(1280, 820);
        draw(app, text, &mut fb, 1280.0, 820.0, 1.0);
    }

    fn installer_at(step: Step) -> App {
        let mut state = InstallerState::demo();
        state.step = step;
        App::new(ThemeKind::Light, GuiMode::Installer, state)
    }

    fn firstboot_at(step: FirstBootStep) -> App {
        let mut app = App::new(ThemeKind::Light, GuiMode::FirstBoot, InstallerState::demo());
        app.fb.step = step;
        app
    }

    fn key(app: &mut App, text: &Text, k: PKey) {
        app.handle_key(k, Modifiers::NONE);
        frame(app, text);
    }

    fn shift_tab(app: &mut App, text: &Text) {
        app.handle_key(
            PKey::Tab,
            Modifiers {
                shift: true,
                ..Modifiers::NONE
            },
        );
        frame(app, text);
    }

    fn click_id(app: &mut App, text: &Text, id: &str) {
        let rect = app
            .hits
            .entries()
            .find(|(_, hid, _)| *hid == id)
            .map(|(r, _, _)| r)
            .unwrap_or_else(|| panic!("no hit region for {id}"));
        app.click(rect.center());
        frame(app, text);
    }

    fn order(app: &App) -> Vec<String> {
        app.focus
            .tab_order()
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn installer_focus_order_per_step() {
        let text = Text::load();
        let themes = ["theme:light", "theme:dark", "theme:glass"];

        let mut app = installer_at(Step::Welcome);
        frame(&mut app, &text);
        let mut expected: Vec<String> = themes.iter().map(|s| s.to_string()).collect();
        expected.extend((0..8).map(|i| format!("lang:{i}")));
        expected.push("nav:next".into());
        assert_eq!(order(&app), expected);
        assert_eq!(app.focus.focused_id(), Some("lang:0"), "step entry focus");

        let mut app = installer_at(Step::Location);
        frame(&mut app, &text);
        let mut expected: Vec<String> = themes.iter().map(|s| s.to_string()).collect();
        expected.extend((0..8).map(|i| format!("tz:{i}")));
        expected.extend(["nav:back".into(), "nav:next".into()]);
        assert_eq!(order(&app), expected);
        assert_eq!(app.focus.focused_id(), Some("tz:0"));

        let mut app = installer_at(Step::Keyboard);
        frame(&mut app, &text);
        let mut expected: Vec<String> = themes.iter().map(|s| s.to_string()).collect();
        expected.extend((0..7).map(|i| format!("kb:{i}")));
        expected.extend(["field:kb_test".into(), "nav:back".into(), "nav:next".into()]);
        assert_eq!(order(&app), expected);

        // Partitions: refused demo disk:2 is registered but
        // never in the Tab order.
        let mut app = installer_at(Step::Partitions);
        frame(&mut app, &text);
        let mut expected: Vec<String> = themes.iter().map(|s| s.to_string()).collect();
        expected.extend(
            [
                "mode:erase",
                "mode:alongside",
                "mode:manual",
                "disk:0",
                "disk:1",
                "toggle:encrypt",
                "toggle:home",
                "toggle:swap",
                "fs:ext4",
                "fs:btrfs",
                "toggle:persist",
                "nav:back",
                "nav:next",
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        assert_eq!(order(&app), expected);
        assert!(
            app.focus
                .controls()
                .iter()
                .any(|c| c.id == "disk:2" && !c.enabled),
            "refused disk registered disabled"
        );

        let mut app = installer_at(Step::Users);
        frame(&mut app, &text);
        let mut expected: Vec<String> = themes.iter().map(|s| s.to_string()).collect();
        expected.extend(
            [
                "field:full_name",
                "field:username",
                "field:hostname",
                "field:password",
                "field:password_confirm",
                "toggle:admin",
                "toggle:autologin",
                "nav:back",
                "nav:next",
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        assert_eq!(order(&app), expected);
        assert_eq!(app.focus.focused_id(), Some("field:full_name"));

        // Summary with the erase acknowledgement unticked:
        // Install is disabled and skipped.
        let mut app = installer_at(Step::Summary);
        frame(&mut app, &text);
        let mut expected: Vec<String> = themes.iter().map(|s| s.to_string()).collect();
        expected.extend(["toggle:ack".into(), "nav:back".into()]);
        assert_eq!(order(&app), expected);
        assert_eq!(app.focus.focused_id(), Some("toggle:ack"));

        let mut app = installer_at(Step::Finished);
        frame(&mut app, &text);
        let mut expected: Vec<String> = themes.iter().map(|s| s.to_string()).collect();
        expected.extend(["nav:explore".into(), "nav:restart".into()]);
        assert_eq!(order(&app), expected);
    }

    #[test]
    fn install_step_blocked_execute_skipped_until_passphrase_ready() {
        let text = Text::load();
        let mut app = installer_at(Step::Install);
        // Demo-render context: the only one that seals the
        // labelled demo plan for the Install step.
        app.demo_render = true;
        frame(&mut app, &text); // demo sealed plan, encrypting
        assert_eq!(
            order(&app),
            vec![
                "theme:light",
                "theme:dark",
                "theme:glass",
                "field:luks_passphrase",
                "field:luks_confirm",
                "run:validate",
                "run:cancel",
            ],
            "blocked Execute is not a Tab stop"
        );
        assert_eq!(app.focus.focused_id(), Some("field:luks_passphrase"));
        // Clicking blocked Execute explains, never dispatches.
        click_id(&mut app, &text, "run:execute");
        assert!(
            app.status.contains("passphrase"),
            "status explains block: {}",
            app.status
        );
        // Type a matching passphrase by keyboard only.
        let secret = "correct-horse-battery-9";
        app.focus.focus("field:luks_passphrase");
        app.text_input(secret);
        key(&mut app, &text, PKey::Tab);
        assert_eq!(app.focus.focused_id(), Some("field:luks_confirm"));
        assert!(
            !app.status.contains(secret),
            "secret echoed: {}",
            app.status
        );
        app.text_input(secret);
        frame(&mut app, &text);
        assert!(
            order(&app).contains(&"run:execute".to_string()),
            "Execute joins Tab order once passphrase ready: {:?}",
            order(&app)
        );
        assert!(!app.status.contains(secret));
        // Announcement is label only.
        app.focus.focus("field:luks_passphrase");
        key(&mut app, &text, PKey::Tab);
        assert_eq!(
            app.status, "Focus: Confirm passphrase, password field",
            "label-only announcement"
        );
    }

    #[test]
    fn tab_wrap_arrows_select_and_step_change_resets_focus() {
        let text = Text::load();
        let mut app = installer_at(Step::Welcome);
        frame(&mut app, &text);
        // Shift+Tab from lang:0 wraps through themes to Next.
        shift_tab(&mut app, &text);
        assert_eq!(app.focus.focused_id(), Some("theme:glass"));
        shift_tab(&mut app, &text);
        shift_tab(&mut app, &text);
        shift_tab(&mut app, &text);
        assert_eq!(app.focus.focused_id(), Some("nav:next"));
        key(&mut app, &text, PKey::Tab);
        assert_eq!(app.focus.focused_id(), Some("theme:light"), "Tab wraps");
        // Arrows in the language radio group move and select.
        app.focus.focus("lang:0");
        key(&mut app, &text, PKey::Down);
        assert_eq!(app.focus.focused_id(), Some("lang:1"));
        assert_eq!(app.state.language, 1, "arrow selects radio");
        assert!(
            app.status.contains("English (United Kingdom)"),
            "{}",
            app.status
        );
        key(&mut app, &text, PKey::End);
        assert_eq!(app.focus.focused_id(), Some("lang:7"));
        assert_eq!(app.state.language, 7);
        // Enter on Next: step change resets focus to entry
        // control and announces step + focus.
        app.focus.focus("nav:next");
        key(&mut app, &text, PKey::Enter);
        assert_eq!(app.state.step, Step::Location);
        assert_eq!(app.focus.focused_id(), Some("tz:0"));
        assert!(app.status.contains("Step: Location"), "{}", app.status);
        assert!(app.status.contains("Focus:"), "{}", app.status);
        // Escape goes back, focus resets again.
        key(&mut app, &text, PKey::Escape);
        assert_eq!(app.state.step, Step::Welcome);
        assert_eq!(app.focus.focused_id(), Some("lang:0"));
    }

    #[test]
    fn home_end_stay_in_text_field_and_space_suppression_expires() {
        let text = Text::load();
        let mut app = installer_at(Step::Users);
        frame(&mut app, &text);
        assert_eq!(app.focus.focused_id(), Some("field:full_name"));
        // Home/End have no cursor to move yet; they must not
        // silently jump focus out of the field.
        key(&mut app, &text, PKey::End);
        assert_eq!(app.focus.focused_id(), Some("field:full_name"));
        key(&mut app, &text, PKey::Home);
        assert_eq!(app.focus.focused_id(), Some("field:full_name"));
        // Space activation outside a field arms suppression of
        // the paired Text(" "); if that event never arrives,
        // the next key disarms it so a later genuine space
        // typed into a field is not swallowed.
        let mut app = installer_at(Step::Partitions);
        frame(&mut app, &text);
        app.focus.focus("disk:1");
        key(&mut app, &text, PKey::Space);
        assert!(app.suppress_space_text);
        key(&mut app, &text, PKey::Tab);
        assert!(!app.suppress_space_text, "suppression expires on next key");
    }

    #[test]
    fn keyboard_activation_parity_with_click() {
        let text = Text::load();
        // Disk selection: click vs Tab+Space land identically.
        let mut clicked = installer_at(Step::Partitions);
        frame(&mut clicked, &text);
        click_id(&mut clicked, &text, "disk:1");
        let mut keyed = installer_at(Step::Partitions);
        frame(&mut keyed, &text);
        keyed.focus.focus("disk:1");
        key(&mut keyed, &text, PKey::Space);
        assert_eq!(clicked.state.disk, 1);
        assert_eq!(keyed.state.disk, clicked.state.disk);
        assert_eq!(keyed.focus.focused_id(), Some("disk:1"));
        // The Space key's paired Text(" ") must not leak.
        keyed.text_input(" ");
        frame(&mut keyed, &text);
        assert_eq!(keyed.state.disk, 1);
        // Toggle: click vs Enter.
        let mut clicked = installer_at(Step::Partitions);
        frame(&mut clicked, &text);
        click_id(&mut clicked, &text, "toggle:encrypt");
        let mut keyed = installer_at(Step::Partitions);
        frame(&mut keyed, &text);
        keyed.focus.focus("toggle:encrypt");
        key(&mut keyed, &text, PKey::Enter);
        assert!(clicked.state.encrypt_root);
        assert_eq!(keyed.state.encrypt_root, clicked.state.encrypt_root);
        assert!(
            keyed.status.contains("Encrypt root (LUKS), on"),
            "{}",
            keyed.status
        );
        // Refused disk: click explains and does not select;
        // direct activation refuses too.
        let mut app = installer_at(Step::Partitions);
        frame(&mut app, &text);
        click_id(&mut app, &text, "disk:2");
        assert_eq!(app.state.disk, 0, "refused disk not selected");
        assert!(app.status.contains("refused"), "{}", app.status);
        app.activate("disk:2");
        assert_eq!(app.state.disk, 0);
    }

    #[test]
    fn users_fields_tab_typing_and_secret_non_echo() {
        let text = Text::load();
        let mut app = installer_at(Step::Users);
        frame(&mut app, &text);
        assert_eq!(app.focus.focused_id(), Some("field:full_name"));
        // Enter in a text field moves to the next field.
        key(&mut app, &text, PKey::Enter);
        assert_eq!(app.focus.focused_id(), Some("field:username"));
        assert!(
            app.status.contains("Username, text field"),
            "{}",
            app.status
        );
        // Tab through to the password field and type a secret.
        key(&mut app, &text, PKey::Tab);
        key(&mut app, &text, PKey::Tab);
        assert_eq!(app.focus.focused_id(), Some("field:password"));
        app.state.user.password.clear();
        let secret = "hunter2-secret-value";
        app.text_input(secret);
        key(&mut app, &text, PKey::Tab);
        assert_eq!(app.focus.focused_id(), Some("field:password_confirm"));
        assert!(
            !app.status.contains(secret),
            "secret echoed: {}",
            app.status
        );
        assert_eq!(app.status, "Focus: Confirm password, password field");
        // Space types one space in a text field (paired Text
        // event), it does not activate anything.
        app.focus.focus("field:full_name");
        let before = app.state.user.full_name.clone();
        app.handle_key(PKey::Space, Modifiers::NONE);
        app.text_input(" ");
        frame(&mut app, &text);
        assert_eq!(app.state.user.full_name, format!("{before} "));
        // Typing with a toggle focused goes nowhere.
        app.focus.focus("toggle:admin");
        app.text_input("zzz");
        assert!(!app.state.user.full_name.contains("zzz"));
    }

    #[test]
    fn summary_ack_enables_install_and_seal_focuses_confirmation() {
        let text = Text::load();
        let mut app = installer_at(Step::Summary);
        frame(&mut app, &text);
        // Clicking disabled Install explains the gate.
        click_id(&mut app, &text, "nav:install");
        assert!(
            app.status.contains("erase acknowledgement"),
            "{}",
            app.status
        );
        assert_eq!(app.state.step, Step::Summary);
        // Space on the acknowledgement enables Install; focus
        // stays put, Install joins the Tab order.
        app.focus.focus("toggle:ack");
        key(&mut app, &text, PKey::Space);
        assert!(app.state.erase_acknowledged);
        assert!(order(&app).contains(&"nav:install".to_string()));
        app.focus.focus("nav:install");
        key(&mut app, &text, PKey::Enter);
        assert_eq!(app.state.step, Step::Install);
        assert_eq!(
            app.focus.focused_id(),
            Some("field:typed_device"),
            "sealing focuses typed confirmation"
        );
        assert!(app.status.contains("confirm the target"), "{}", app.status);
    }

    #[test]
    fn summary_digest_approval_is_not_a_tautology() {
        let text = Text::load();
        // Summary renders and captures the displayed digest.
        let mut app = installer_at(Step::Summary);
        app.state.erase_acknowledged = true;
        frame(&mut app, &text);
        let shown = app.summary_digest.clone().expect("summary digest captured");
        assert_eq!(shown.len(), 64);
        // A digest that drifted from what Summary showed
        // refuses to seal, staying on Summary.
        app.summary_digest = Some("0".repeat(64));
        app.activate("nav:install");
        assert_eq!(app.state.step, Step::Summary);
        assert!(app.wizard.is_none());
        assert!(app.status.contains("digest"), "{}", app.status);
        // No captured approval at all also refuses.
        app.summary_digest = None;
        app.activate("nav:install");
        assert_eq!(app.state.step, Step::Summary);
        assert!(app.wizard.is_none());
        // The displayed digest seals, and confirm binds to it.
        app.summary_digest = Some(shown);
        app.activate("nav:install");
        assert_eq!(app.state.step, Step::Install);
        let device = app.wizard.as_ref().unwrap().manifest().disk_device.clone();
        app.typed_device = device;
        // Tampering with the approval after sealing refuses
        // confirmation (the run cannot approve itself).
        app.summary_digest = Some("0".repeat(64));
        app.activate("run:confirm");
        assert!(
            app.status.contains("digest") || app.status.contains("mismatch"),
            "{}",
            app.status
        );
        assert_eq!(
            app.wizard.as_ref().unwrap().phase(),
            &crabby_installer::wizard_run::RunPhase::AwaitingConfirmation
        );
    }

    #[test]
    fn probed_state_refused_disks_skipped() {
        let text = Text::load();
        let mut state = InstallerState::demo();
        state.step = Step::Partitions;
        state.data_source = "probed from this machine".into();
        // Probed-shaped data: mounted root disk refused, one
        // offerable disk, live medium refused.
        state.disks[0].refusal = Some("mounted partitions: / is on this disk".into());
        state.disk = 1;
        let mut app = App::new(ThemeKind::Dark, GuiMode::Installer, state);
        frame(&mut app, &text);
        let order = order(&app);
        assert!(order.contains(&"disk:1".to_string()));
        assert!(!order.contains(&"disk:0".to_string()), "{order:?}");
        assert!(!order.contains(&"disk:2".to_string()), "{order:?}");
        // Arrow inside the disk group cannot land on a refusal.
        app.focus.focus("disk:1");
        key(&mut app, &text, PKey::Down);
        assert_eq!(app.focus.focused_id(), Some("disk:1"));
        assert_eq!(app.state.disk, 1);
    }

    #[test]
    fn firstboot_focus_order_and_locked_telemetry() {
        let text = Text::load();
        let themes = ["theme:light", "theme:dark", "theme:glass"];
        let cases: [(FirstBootStep, Vec<&str>, &str); 7] = [
            (FirstBootStep::Welcome, vec!["fb:next"], "fb:next"),
            (
                FirstBootStep::Locale,
                vec![
                    "fb:locale-language",
                    "fb:locale-keyboard",
                    "fb:locale-timezone",
                    "fb:back",
                    "fb:next",
                ],
                "fb:locale-language",
            ),
            (
                FirstBootStep::Appearance,
                vec![
                    "fb:theme:light",
                    "fb:theme:dark",
                    "fb:theme:glass",
                    "fb:accent:0",
                    "fb:accent:1",
                    "fb:accent:2",
                    "fb:accent:3",
                    "fb:accent:4",
                    "fb:back",
                    "fb:next",
                ],
                "fb:theme:light",
            ),
            (
                FirstBootStep::Defaults,
                vec![
                    "fb:browser",
                    "fb:mail",
                    "fb:open-files",
                    "fb:back",
                    "fb:next",
                ],
                "fb:browser",
            ),
            (
                FirstBootStep::Privacy,
                vec![
                    "fb:recent",
                    "fb:clipboard",
                    "fb:agent",
                    "fb:back",
                    "fb:next",
                ],
                "fb:recent",
            ),
            (
                FirstBootStep::Updates,
                vec![
                    "fb:updates-stable",
                    "fb:updates-manual",
                    "fb:back",
                    "fb:next",
                ],
                "fb:updates-stable",
            ),
            (FirstBootStep::Done, vec!["fb:back", "fb:finish"], "fb:back"),
        ];
        for (step, expected, entry) in cases {
            let mut app = firstboot_at(step);
            frame(&mut app, &text);
            let mut full: Vec<String> = themes.iter().map(|s| s.to_string()).collect();
            full.extend(expected.iter().map(|s| s.to_string()));
            assert_eq!(order(&app), full, "first-boot {step:?} order");
            assert_eq!(
                app.focus.focused_id(),
                Some(entry),
                "first-boot {step:?} entry"
            );
        }
        // Locked telemetry: registered disabled, click explains.
        let mut app = firstboot_at(FirstBootStep::Privacy);
        frame(&mut app, &text);
        assert!(app
            .focus
            .controls()
            .iter()
            .any(|c| c.id == "fb:telemetry-locked" && !c.enabled));
        click_id(&mut app, &text, "fb:telemetry-locked");
        assert!(app.status.contains("locked off"), "{}", app.status);
        // Appearance arrows select theme/accent.
        let mut app = firstboot_at(FirstBootStep::Appearance);
        frame(&mut app, &text);
        key(&mut app, &text, PKey::Right);
        assert_eq!(app.focus.focused_id(), Some("fb:theme:dark"));
        assert_eq!(app.fb.theme, ThemeChoice::Dark);
        assert_eq!(app.kind, ThemeKind::Dark);
        app.focus.focus("fb:accent:0");
        key(&mut app, &text, PKey::Right);
        assert_eq!(app.fb.accent, 1);
        // Whole first-boot flow by keyboard: Enter on Next
        // each step, Finish on Done. Finish applies into a
        // fixture config home, never the real one.
        let mut app = firstboot_at(FirstBootStep::Welcome);
        let fb_config = std::env::temp_dir().join(format!(
            "crabby-fb-kbd-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&fb_config).unwrap();
        app.fb_config_home = Some(fb_config.clone());
        frame(&mut app, &text);
        for expected in [
            FirstBootStep::Locale,
            FirstBootStep::Appearance,
            FirstBootStep::Defaults,
            FirstBootStep::Privacy,
            FirstBootStep::Updates,
            FirstBootStep::Done,
        ] {
            app.focus.focus("fb:next");
            key(&mut app, &text, PKey::Enter);
            assert_eq!(app.fb.step, expected);
        }
        app.focus.focus("fb:finish");
        key(&mut app, &text, PKey::Enter);
        assert!(app.status.contains("Choices applied"), "{}", app.status);
        assert!(app.fb_applied);
        assert!(fb_config.join("crabby/settings.toml").exists());
        assert!(fb_config.join("crabby/first-boot-done").exists());
        let _ = std::fs::remove_dir_all(&fb_config);
    }
    #[test]
    fn manual_partition_rows_home_swap_bios_and_format_toggle() {
        assert_eq!(format_size_mib(2), "2 MiB");
        assert_eq!(format_size_mib(512), "512 MiB");
        assert_eq!(format_size_mib(1024), "1 GiB");
        assert_eq!(format_size_mib(1536), "1536 MiB");
        assert_eq!(format_size_mib(4096), "4 GiB");
        let text = Text::load();
        // UEFI manual: root/ESP/home/swap radios per
        // partition plus the home-format toggle; clear
        // buttons disabled (out of Tab order) until chosen.
        let mut app = installer_at(Step::Partitions);
        app.state.mode = PartitionMode::Manual;
        frame(&mut app, &text);
        let ids = order(&app);
        for id in [
            "manual-root:0",
            "manual-esp:0",
            "manual-home:0",
            "manual-swap:0",
            "manual-home:2",
            "toggle:manual-home-format",
        ] {
            assert!(ids.contains(&id.to_string()), "{id} in {ids:?}");
        }
        assert!(!ids.contains(&"manual-bios-grub:0".to_string()), "{ids:?}");
        assert!(!ids.contains(&"manual-clear-home".to_string()), "{ids:?}");
        click_id(&mut app, &text, "manual-home:2");
        assert_eq!(app.state.manual_home, Some(2));
        click_id(&mut app, &text, "manual-swap:1");
        assert_eq!(app.state.manual_swap, Some(1));
        assert!(!app.state.manual_home_format);
        click_id(&mut app, &text, "toggle:manual-home-format");
        assert!(app.state.manual_home_format);
        // Keyboard: focus the format toggle, Space flips it
        // back, announcement names it.
        app.focus.focus("toggle:manual-home-format");
        key(&mut app, &text, PKey::Space);
        assert!(!app.state.manual_home_format);
        assert!(
            app.status.contains("Format /home partition"),
            "{}",
            app.status
        );
        // Clear buttons now enabled; clearing home keeps swap.
        frame(&mut app, &text);
        assert!(order(&app).contains(&"manual-clear-home".to_string()));
        click_id(&mut app, &text, "manual-clear-home");
        assert_eq!(app.state.manual_home, None);
        assert_eq!(app.state.manual_swap, Some(1));
        // Disk change resets every manual selection.
        app.state.manual_root = Some(1);
        app.state.manual_esp = Some(0);
        app.state.manual_home = Some(2);
        app.state.manual_home_format = true;
        app.activate("disk:1");
        assert_eq!(app.state.manual_root, None);
        assert_eq!(app.state.manual_esp, None);
        assert_eq!(app.state.manual_home, None);
        assert_eq!(app.state.manual_swap, None);
        assert_eq!(app.state.manual_bios_grub, None);
        assert!(!app.state.manual_home_format);
        // BIOS manual: bios_grub radio replaces ESP.
        let mut app = installer_at(Step::Partitions);
        app.state.mode = PartitionMode::Manual;
        app.state.requirements.uefi = false;
        frame(&mut app, &text);
        let ids = order(&app);
        assert!(ids.contains(&"manual-bios-grub:0".to_string()), "{ids:?}");
        assert!(!ids.contains(&"manual-esp:0".to_string()), "{ids:?}");
        click_id(&mut app, &text, "manual-bios-grub:0");
        assert_eq!(app.state.manual_bios_grub, Some(0));
    }

    #[test]
    fn sealing_clears_state_password_after_prepare_captures_it() {
        let text = Text::load();
        let mut app = installer_at(Step::Summary);
        app.state.erase_acknowledged = true;
        assert!(!app.state.user.password.is_empty());
        frame(&mut app, &text);
        // Summary render alone does not clear: the plan is
        // still being reviewed.
        assert!(!app.state.user.password.is_empty());
        // Digest drift refusal: run dropped, password kept
        // for re-review.
        let shown = app.summary_digest.clone().unwrap();
        app.summary_digest = Some("0".repeat(64));
        app.activate("nav:install");
        assert!(app.wizard.is_none());
        assert!(!app.state.user.password.is_empty());
        // Successful seal: prepare captured it, state wiped.
        app.summary_digest = Some(shown);
        app.activate("nav:install");
        assert_eq!(app.state.step, Step::Install);
        assert!(app.wizard.is_some());
        assert!(app.state.user.password.is_empty());
        assert!(app.state.user.password_confirm.is_empty());
    }
}

#[cfg(test)]
mod render_dest_tests {
    use super::check_render_destination;
    #[test]
    fn symlinked_destination_and_parent_refused() {
        let base = std::env::temp_dir().join(format!("crabby-render-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(check_render_destination(&base.join("link.png")).is_err());
            assert!(check_render_destination(&base.join("linkdir/new.png")).is_err());
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(check_render_destination(&base.join("real/new.png")).is_ok());
        assert!(check_render_destination(&base.join("real/victim.png")).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// Collect argv as UTF-8 strings. `std::env::args()` panics
/// (rc101) on a non-UTF8 argument; a usage error is the honest
/// refusal, so collect via `args_os` and convert explicitly.
fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

#[cfg(test)]
mod utf8_args_tests {
    use super::utf8_args;
    use std::ffi::OsString;

    #[test]
    fn valid_utf8_args_pass_through() {
        let got = utf8_args([OsString::from("--help"), OsString::from("x")].into_iter()).unwrap();
        assert_eq!(got, vec!["--help".to_string(), "x".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe]);
        assert!(utf8_args([OsString::from("ok"), bad].into_iter()).is_err());
    }
}

#[cfg(test)]
mod demo_gate_and_env_tests {
    use super::*;

    #[test]
    fn invalid_env_theme_and_step_are_usage_errors() {
        assert_eq!(env_theme(None).unwrap(), None);
        assert_eq!(
            env_theme(Some("dark".into())).unwrap(),
            Some(ThemeKind::Dark)
        );
        assert!(env_theme(Some("neon".into())).is_err());
        assert!(env_theme(Some(String::new())).is_err());
        assert_eq!(env_step(None).unwrap(), None);
        assert_eq!(
            env_step(Some("summary".into())).unwrap(),
            Some(Step::Summary)
        );
        assert!(env_step(Some("bogus".into())).is_err());
        assert!(env_step(Some(String::new())).is_err());
        // HELP names every first-boot step, locale included.
        assert!(
            HELP.contains("welcome locale appearance defaults privacy updates done"),
            "HELP first-boot steps"
        );
    }

    #[test]
    fn demo_seal_only_for_demo_render() {
        // Interactive/probed (demo_render false): a step jump to
        // Install seals nothing and grants no acknowledgement.
        let mut app = App::new(ThemeKind::Light, GuiMode::Installer, InstallerState::demo());
        app.state.step = Step::Install;
        app.ensure_wizard_demo();
        assert!(app.wizard.is_none(), "no seal outside demo render");
        assert!(!app.state.erase_acknowledged);
        assert!(app.summary_digest.is_none());
        // Demo screenshot render: the labelled demo seal binds
        // the rendered Ready view, still with no Summary digest
        // (dispatch stays refused for the demo run).
        app.demo_render = true;
        app.ensure_wizard_demo();
        assert!(app.wizard.is_some(), "demo render seals demo plan");
        assert!(app.state.erase_acknowledged);
        assert!(app.summary_digest.is_none());
    }

    #[test]
    fn firstboot_finish_failure_keeps_wizard_open_without_marker() {
        let base = std::env::temp_dir().join(format!(
            "crabby-fb-fail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(base.join("crabby")).unwrap();
        // Non-UTF8 existing settings: apply refuses, Finish
        // surfaces it, no marker, wizard stays usable.
        std::fs::write(base.join("crabby/settings.toml"), [0xff, 0xfe]).unwrap();
        let mut app = App::new(ThemeKind::Light, GuiMode::FirstBoot, InstallerState::demo());
        app.fb.step = FirstBootStep::Done;
        app.fb_config_home = Some(base.clone());
        app.activate("fb:finish");
        assert!(!app.fb_applied);
        assert!(
            app.status.contains("Could not apply choices"),
            "{}",
            app.status
        );
        assert!(!base.join("crabby/first-boot-done").exists());
        // Fix the blocker and Finish succeeds on retry.
        std::fs::remove_file(base.join("crabby/settings.toml")).unwrap();
        app.activate("fb:finish");
        assert!(app.fb_applied, "{}", app.status);
        assert!(base.join("crabby/settings.toml").exists());
        assert!(base.join("crabby/first-boot-done").exists());
        // Double Finish does not re-apply.
        app.activate("fb:finish");
        assert!(app.status.contains("already applied"), "{}", app.status);
        let _ = std::fs::remove_dir_all(&base);
    }
}
