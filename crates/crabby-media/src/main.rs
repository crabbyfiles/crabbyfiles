//! Crabby Media — music/video player + library UI on the Crabby UI
//! engine (own platform/render/text/theme crates, no frameworks).
//!
//! Library scan, tags, search, playlists, queue, shuffle/repeat,
//! seek and subtitle selection are real model code (see the
//! library crate). Audio decoding is real (WAV incl. ADPCM, AIFF,
//! FLAC, Ogg Vorbis/FLAC, MPEG Layers I/II/III, ALAC; pure Rust) with
//! ALSA-direct / player-pipe / decode-only output. Video files
//! (AVI, MP4/MOV) demux with a frame index; Motion JPEG and raw
//! frames render in the video panel at the transport position
//! while a decodable audio track plays through the engine, and
//! inter-frame codecs (H.264 etc.) are labeled indexed-only.
//! Matroska/WebM files demux at probe level: the video panel
//! lists their real container/track/chapter/duration info,
//! shows the active embedded text-subtitle cue (extracted
//! from Clusters) at the transport position, and says plainly
//! that video decoding is not implemented yet. MP4/M4A files
//! probe the same way (brands, tracks with esds-resolved
//! codecs, ilst metadata, chapters, faststart layout) in
//! the library, the video panel and `--probe`, and their
//! embedded text-subtitle cues (`tx3g`/`text`/`wvtt`/`stpp`)
//! extract from the sample tables into the same cue overlay;
//! AAC synthesis and inter-frame video decoding stay
//! named stubs; ALAC synthesizes PCM from its indexed
//! sample-table frames.
//! The transport label always says which path is active. With no
//! folder arguments the catalog is built-in demo data (stub
//! output) and the title bar labels it "Demo data".
//!
//! Real folders restore the previous session (playlists, recently
//! played, queue + position, volume/mute, shuffle/repeat) from a
//! local state file (`persist`, `--state PATH` /
//! `CRABBY_MEDIA_STATE`, `--no-state` disables) and never autoplay
//! on launch: the restored queue starts paused. The action chips
//! under the view title play / queue-next / add to playlist /
//! create playlists; the list scrolls (wheel, PageUp/PageDown);
//! search is click-to-focus (Ctrl+F), Space toggles playback only
//! when search is not focused, M mutes, N/P skip tracks,
//! S toggles shuffle, R cycles repeat, +/- adjust volume,
//! Up/Down move the selection, Enter plays it, and the CC pill cycles
//! subtitle tracks. `--help` lists usage; unknown options are an
//! error instead of being scanned as folders.
//!
//! Usage: crabby-media [folder ...]   (scan real folders)
//!        crabby-media --probe <file> [--resample <hz>] [--dump-pcm <f>]
//!        [--dump-frame <f.ppm>] (decode headlessly, print stats)
//! Env hooks for screenshots/tests:
//!   CRABBY_MEDIA_RENDER=/path/out.ppm   headless render, then exit
//!   CRABBY_MEDIA_RENDER_DELAY_MS=n      let playback advance first
//!   CRABBY_MEDIA_SEEK_SECS=n            seek before headless render
//!   CRABBY_MEDIA_THEME=light|dark|glass
//!   CRABBY_MEDIA_VIEW=library|songs|videos|albums|artists|playlists|recent|smart|settings
//!   CRABBY_UI_SCALE=<pct> (shared suite density override) also
//!   scales the headless framebuffer: 125% renders 1600x1000 and
//!   150% renders 1920x1200 physical pixels for the same
//!   1280x800 logical window (issue #11 display-scale QA). Layout
//!   geometry grows sub-linearly (sqrt of scale) while text grows
//!   linearly, so labels keep fitting at 125%/150%.
//!   CRABBY_MEDIA_RENDER_STATE=search-no-matches|queue-shuffle|recent|keyboard|settings
//!     (screenshot states; unknown names are inert)
//!   CRABBY_MEDIA_RENDER_SIZE=<w>x<h>  logical render window
//!     (e.g. 2560x1440 desktop, 1366x768 laptop; strict parse,
//!     default 1280x800; layout adapts, UI scale still applies)

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crabby_media::analysis::{
    downmix, loudness, spectrogram, synthetic_pcm, waveform_buckets, Loudness, Spectrogram,
    WaveBucket,
};
use crabby_media::demo::demo_library;
use crabby_media::i18n::Locale;
use crabby_media::persist;
use crabby_media::playlist_io::{
    export_m3u, export_pls, export_xspf, parse_playlist, playlist_from_import, resolve_import,
    PlaylistFormat,
};
use crabby_media::settings::{EqPreset, NormalizeMode};
use crabby_media::smart::{
    presets as smart_presets, stats_from_recent, SmartPlaylist, StatsMap, TrackStats,
};
use crabby_media::{
    format_duration, load_embedded_cues, load_lyrics_for_track, open_decoder, open_video,
    AudioOutput, CueSheet, Library, Lyrics, MediaKind, PlaybackState, Player, Playlist, Query,
    RecentlyPlayed, RepeatMode, ScanOptions, SortOrder, Track, VideoDecoder,
};
use crabby_suite_ui::chrome as suite;
use crabby_text::{AlphaBitmap, Font};
use foundation::{Color, Point, Rect};
use platform::{create_window, Event, Key, MouseButton, WindowConfig};
use render::{Framebuffer, Painter};
use ui::{Theme, ThemeKind};

// ---------- brand palette (navy / crab / paper) ----------
const NAVY: Color = Color::rgb(0x12, 0x2a, 0x45);
const NAVY_DEEP: Color = Color::rgb(0x0d, 0x1f, 0x36);
const CRAB: Color = Color::rgb(0xf0, 0x64, 0x23);
const PAPER: Color = Color::rgb(0xf7, 0xf2, 0xe9);
const PAPER_CARD: Color = Color::rgb(0xff, 0xfd, 0xf8);
/// Media's allowed per-app accent: deep teal, always blended
/// with the suite palette's `info` token (never a Media-only
/// palette). Coral (`suite::palette().accent`) stays primary.
const TEAL_DEEP: Color = Color::rgb(0x0b, 0x5e, 0x63);
const TEAL_BRIGHT: Color = Color::rgb(0x2d, 0xc4, 0xb6);

/// Unified-system tokens for Media surfaces, derived from
/// `suite::palette` + density metrics. One place computes every
/// surface/ink so draw and contrast tests share the values.
#[derive(Clone, Copy)]
struct MediaPalette {
    bg_top: Color,
    bg_bottom: Color,
    chrome: Color,
    chrome_bottom: Color,
    sidebar: Color,
    content: Color,
    card: Color,
    ink: Color,
    muted: Color,
    line: Color,
    accent: Color,
    accent_ink: Color,
    on_accent: Color,
    teal: Color,
    teal_soft: Color,
    shadow: Color,
}

fn media_palette(kind: ThemeKind) -> MediaPalette {
    let pal = suite::palette(kind);
    match kind {
        ThemeKind::Light => MediaPalette {
            bg_top: PAPER,
            bg_bottom: PAPER.lerp(TEAL_DEEP, 0.06),
            chrome: NAVY_DEEP.lerp(TEAL_DEEP, 0.22),
            chrome_bottom: NAVY.lerp(TEAL_DEEP, 0.30),
            sidebar: NAVY.lerp(TEAL_DEEP, 0.26),
            content: PAPER_CARD,
            card: Color::WHITE,
            ink: Color::rgb(0x1c, 0x2b, 0x3a),
            muted: Color::rgb(0x4f, 0x5f, 0x6d),
            line: Color::rgb(0xdf, 0xd6, 0xc4),
            accent: pal.accent,
            accent_ink: pal.accent_ink,
            on_accent: pal.on_accent,
            teal: pal.info.lerp(TEAL_DEEP, 0.25),
            teal_soft: pal.info.with_alpha(30),
            shadow: pal.shadow,
        },
        ThemeKind::Dark => MediaPalette {
            bg_top: Color::rgb(0x0b, 0x1d, 0x29),
            bg_bottom: Color::rgb(0x07, 0x14, 0x20),
            chrome: Color::rgb(0x08, 0x18, 0x24),
            chrome_bottom: Color::rgb(0x0c, 0x24, 0x31),
            sidebar: Color::rgb(0x0d, 0x23, 0x30),
            content: Color::rgb(0x10, 0x26, 0x33),
            card: Color::WHITE.with_alpha(16),
            ink: Color::WHITE,
            muted: Color::rgb(0xb4, 0xc9, 0xd6),
            line: Color::WHITE.with_alpha(36),
            accent: pal.accent,
            accent_ink: pal.accent_ink,
            on_accent: pal.on_accent,
            teal: TEAL_BRIGHT.lerp(pal.info, 0.30),
            teal_soft: TEAL_BRIGHT.with_alpha(34),
            shadow: pal.shadow,
        },
        ThemeKind::Glass => MediaPalette {
            bg_top: Color::rgb(0x0e, 0x33, 0x42),
            bg_bottom: Color::rgb(0x05, 0x12, 0x1c),
            chrome: Color::rgb(0x07, 0x20, 0x2c).with_alpha(205),
            chrome_bottom: Color::rgb(0x0a, 0x2b, 0x38).with_alpha(205),
            sidebar: Color::rgb(0x0a, 0x2a, 0x38).with_alpha(175),
            content: Color::rgb(0x0d, 0x24, 0x31).with_alpha(228),
            card: Color::WHITE.with_alpha(22),
            ink: Color::WHITE,
            muted: Color::rgb(0xc2, 0xd8, 0xde),
            line: Color::WHITE.with_alpha(44),
            accent: pal.accent,
            accent_ink: pal.accent_ink,
            on_accent: pal.on_accent,
            teal: TEAL_BRIGHT.lerp(pal.info, 0.22),
            teal_soft: TEAL_BRIGHT.with_alpha(42),
            shadow: pal.shadow,
        },
    }
}

/// WCAG contrast ratio between two opaque colors.
#[cfg(test)]
fn contrast_ratio(a: Color, b: Color) -> f32 {
    let (la, lb) = (a.relative_luminance(), b.relative_luminance());
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Card corner radius from density tokens, clamped to the
/// unified 10-14px card language.
fn card_radius() -> f32 {
    (crabby_suite_ui::density_metrics().radius_xl + 2.0 * layout_s()).clamp(10.0, 14.0)
}
fn control_radius() -> f32 {
    crabby_suite_ui::density_metrics().radius_md + 2.0 * layout_s()
}

// ---------- text (same approach as crabby-shell) ----------
struct Text {
    font: Option<Font>,
    cache: RefCell<HashMap<(char, u32), (AlphaBitmap, f32)>>,
}
impl Text {
    fn load() -> Self {
        // Shared density/scale/text settings (Shell/Explorer
        // Settings) drive this app's text, buttons and rows.
        static DENSITY_ONCE: std::sync::Once = std::sync::Once::new();
        DENSITY_ONCE.call_once(|| {
            crabby_suite_ui::load_and_publish_density();
        });
        Self {
            font: crabby_text::load_ui_font(),
            cache: RefCell::new(HashMap::new()),
        }
    }
    fn width(&self, s: &str, size: f32) -> f32 {
        let size = size * crabby_suite_ui::current_density().text();
        self.font
            .as_ref()
            .map(|f| f.measure(s, size))
            .unwrap_or(s.len() as f32 * size * 0.55)
    }
    fn draw(&self, p: &mut Painter, s: &str, x: f32, baseline: f32, size: f32, color: Color) {
        let size = size * crabby_suite_ui::current_density().text();
        let Some(font) = &self.font else { return };
        let k = p.scale();
        let ds = size * k;
        let mut pen = x;
        for ch in s.chars() {
            let key = (ch, (ds * 16.0).round() as u32);
            let mut cache = self.cache.borrow_mut();
            if !cache.contains_key(&key) {
                let gid = font.glyph_id(ch);
                let adv = font.advance(gid) * size / font.units_per_em() as f32;
                cache.insert(key, (font.rasterize(gid, ds), adv));
            }
            let (bmp, adv) = &cache[&key];
            let adv = *adv;
            p.glyph_at(
                bmp,
                pen + bmp.left as f32 / k,
                baseline - bmp.top as f32 / k,
                color,
            );
            drop(cache);
            pen += adv;
        }
    }
    fn fit(&self, s: &str, size: f32, max: f32) -> String {
        if self.width(s, size) <= max {
            return s.into();
        }
        // Incremental measure: O(n) char widths instead of
        // re-measuring the growing prefix per character.
        let ellipsis = self.width("…", size);
        let mut out = String::new();
        let mut used = 0.0f32;
        let mut buf = [0u8; 4];
        for ch in s.chars() {
            let cw = self.width(ch.encode_utf8(&mut buf), size);
            if used + cw + ellipsis > max {
                break;
            }
            used += cw;
            out.push(ch);
        }
        out.push('…');
        out
    }
    fn draw_fit(
        &self,
        p: &mut Painter,
        s: &str,
        x: f32,
        baseline: f32,
        size: f32,
        max: f32,
        color: Color,
    ) {
        let s = self.fit(s, size, max);
        self.draw(p, &s, x, baseline, size, color);
    }
    fn draw_right(
        &self,
        p: &mut Painter,
        s: &str,
        right: f32,
        baseline: f32,
        size: f32,
        color: Color,
    ) {
        let w = self.width(s, size);
        self.draw(p, s, right - w, baseline, size, color);
    }
}

// ---------- app state ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum View {
    Library,
    Songs,
    Videos,
    Albums,
    Artists,
    Playlists,
    Recent,
    Smart,
    Settings,
}

impl View {
    fn title_in(self, l: Locale) -> &'static str {
        l.tr(match self {
            View::Library => "library",
            View::Songs => "songs",
            View::Videos => "videos",
            View::Albums => "albums",
            View::Artists => "artists",
            View::Playlists => "playlists",
            View::Recent => "recent",
            View::Smart => "smart",
            View::Settings => "settings",
        })
    }
}

struct App {
    library: Library,
    playlists: Vec<Playlist>,
    player: Player,
    recent: RecentlyPlayed,
    theme: Theme,
    locale: Locale,
    view: View,
    query: String,
    selected: Option<u64>,
    smart: Vec<SmartPlaylist>,
    smart_selected: usize,
    demo_stats: StatsMap,
    spec: Option<Spectrogram>,
    spec_wave: Vec<WaveBucket>,
    spec_loud: Option<Loudness>,
    spec_label: String,
    demo: bool,
    status: String,
    /// First visible row index (wheel / PageUp / PageDown).
    scroll: usize,
    playlist_selected: usize,
    settings_selected: usize,
    search_focus: bool,
    /// Cached nav counts: the library is immutable after scan,
    /// so albums()/artists() maps are not rebuilt per frame.
    album_count: usize,
    artist_count: usize,
    /// Local session state file (real folders only).
    state_path: Option<PathBuf>,
    /// The saved session existed but was unreadable at
    /// startup: saves are refused for the whole session so
    /// the original file is never clobbered by a fresh
    /// empty session (it stays for manual recovery).
    state_load_failed: bool,
    /// Bookmarks + unknown (future-build) state lines loaded
    /// at startup, carried through every save so the GUI
    /// never silently drops state it does not display.
    preserved_bookmarks: Vec<(PathBuf, f64, String)>,
    preserved_unknown_lines: Vec<String>,
    /// Dropped-entry count last surfaced in the status line
    /// for a truncated session save, so debounced saves do
    /// not repeat the same notice (0 = nothing to report).
    state_truncation_reported: usize,
    state_dirty_since: Option<Instant>,
    last_click: Option<(u64, Instant)>,
    /// Open video decoder for the current track, cached by id.
    video_dec: RefCell<Option<(u64, VideoDecoder)>>,
    /// Last decoded video frame (track id, frame index, image,
    /// label), so redraws do not re-decode the same frame.
    video_frame: RefCell<Option<(u64, usize, render::image::Image, String)>>,
    /// Parsed subtitle cue sheet for the current track.
    cue_sheet: RefCell<Option<(u64, usize, CueSheet)>>,
    /// Decoded cover art for the current track, cached by id
    /// (None image = track has no decodable art).
    cover_img: RefCell<Option<(u64, Option<render::image::Image>)>>,
    /// Lyrics sheet for the current track, cached by id
    /// (None = no sidecar or embedded lyrics).
    lyrics_cache: RefCell<Option<(u64, Option<Lyrics>)>>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl App {
    fn new(view: View, kind: ThemeKind, folders: &[PathBuf], state_path: Option<PathBuf>) -> Self {
        let (library, playlists, demo, status) = if folders.is_empty() {
            let (lib, playlists) = demo_library();
            (lib, playlists, true, "Demo catalog loaded".to_string())
        } else {
            let mut lib = Library::new();
            // Honour the saved scan settings: peek the state
            // file (bounded load) before scanning. A failed
            // peek falls back to defaults; the full restore
            // below still reports an unreadable state file.
            let mut scan_options = ScanOptions::default();
            if let Some(path) = &state_path {
                if let Ok(saved) = persist::load(path) {
                    scan_options.include_hidden = saved.settings.scan_hidden;
                    scan_options.follow_symlinks = saved.settings.scan_follow_symlinks;
                }
            }
            let report = lib.scan(folders, &scan_options);
            let status = format!(
                "Scanned {} audio, {} video ({} errors)",
                report.audio, report.video, report.errors
            );
            (lib, Vec::new(), false, status)
        };
        let theme = match kind {
            ThemeKind::Light => suite::theme_for(ThemeKind::Light).with_accent(CRAB),
            ThemeKind::Dark => suite::theme_for(ThemeKind::Dark).with_accent(CRAB),
            ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
        };
        let mut app = Self {
            library,
            playlists,
            player: if demo {
                Player::new(now_secs() ^ 0xC0FF_EE15)
            } else {
                Player::with_engine(now_secs() ^ 0xC0FF_EE15)
            },
            recent: RecentlyPlayed::default(),
            smart: smart_presets(),
            smart_selected: 0,
            demo_stats: StatsMap::new(),
            spec: None,
            spec_wave: Vec::new(),
            spec_loud: None,
            spec_label: String::new(),
            theme,
            locale: Locale::from_env(),
            view,
            query: String::new(),
            selected: None,
            demo,
            status,
            scroll: 0,
            playlist_selected: 0,
            settings_selected: 0,
            search_focus: false,
            album_count: 0,
            artist_count: 0,
            state_path: if demo { None } else { state_path },
            state_load_failed: false,
            preserved_bookmarks: Vec::new(),
            preserved_unknown_lines: Vec::new(),
            state_truncation_reported: 0,
            state_dirty_since: None,
            last_click: None,
            video_dec: RefCell::new(None),
            video_frame: RefCell::new(None),
            cue_sheet: RefCell::new(None),
            cover_img: RefCell::new(None),
            lyrics_cache: RefCell::new(None),
        };
        app.album_count = app.library.albums().len();
        app.artist_count = app.library.artists().len();
        // Start on the first playlist (or first tracks) so the
        // now-playing bar and queue show real model state.
        let queue: Vec<u64> = if let Some(pl) = app.playlists.first() {
            let mut q = pl.track_ids.clone();
            // A couple more after the playlist so "Up next" is full.
            for t in app.library.tracks() {
                if q.len() >= 6 {
                    break;
                }
                if t.kind == MediaKind::Audio && !q.contains(&t.id) {
                    q.push(t.id);
                }
            }
            q
        } else {
            app.library.tracks().iter().take(12).map(|t| t.id).collect()
        };
        if app.demo {
            // Labeled demo listening stats so smart presets show
            // real evaluated results over the demo catalog.
            let now = now_secs();
            for (i, t) in app.library.tracks().iter().enumerate() {
                app.demo_stats.insert(
                    t.id,
                    TrackStats {
                        rating: [5u8, 4, 5, 3, 5, 4, 3, 4, 2, 3, 0, 0][i % 12],
                        play_count: [42u32, 31, 18, 12, 27, 9, 15, 11, 6, 8, 0, 0][i % 12],
                        last_played_secs: if i % 4 == 0 {
                            now.saturating_sub(200 * 86_400)
                        } else {
                            now.saturating_sub((i as u64 + 1) * 86_400)
                        },
                        added_seq: t.id,
                    },
                );
            }
        }
        if app.demo {
            if !queue.is_empty() {
                app.player
                    .play_queue(&app.library, queue, 0, &mut app.recent, now_secs());
                // Screenshot-friendly position; harmless in live use.
                app.player.seek(&app.library, 134.0);
                app.selected = app.player.current_id();
            }
        } else {
            // Real folders: restore the saved session when present
            // and never autoplay on launch.
            let mut restored = false;
            if let Some(path) = app.state_path.clone() {
                if path.exists() {
                    match persist::load(&path) {
                        Ok(state) => {
                            app.preserved_bookmarks = state.bookmarks.clone();
                            app.preserved_unknown_lines = state.unknown_lines.clone();
                            let report = persist::apply(
                                &state,
                                &app.library,
                                &mut app.playlists,
                                &mut app.recent,
                                &mut app.player,
                            );
                            let dropped = report.playlist_tracks_dropped
                                + report.recent_dropped
                                + report.queue_dropped;
                            app.status = format!(
                                "{} - session restored ({} playlists{}), paused",
                                app.status,
                                report.playlists,
                                if dropped > 0 {
                                    format!(", {dropped} missing files dropped")
                                } else {
                                    String::new()
                                }
                            );
                            restored = true;
                            if app.player.settings.autoplay_on_launch
                                && app.player.settings.resume_on_launch
                                && app.player.start_restored(
                                    &app.library,
                                    &mut app.recent,
                                    now_secs(),
                                )
                            {
                                app.status = format!("{} - autoplay on launch", app.status);
                            }
                        }
                        Err(e) => {
                            // Remember for the whole session:
                            // debounced and exit saves must
                            // not overwrite the unreadable
                            // file with a fresh empty session.
                            app.state_load_failed = true;
                            app.status = format!(
                                "{} - saved session unreadable: {e}; session saving disabled so the original file is not overwritten",
                                app.status
                            );
                        }
                    }
                }
            }
            if !restored && !queue.is_empty() {
                let first = queue.first().copied();
                app.player.restore_queue(&app.library, queue, first);
            }
            app.selected = app.player.current_id();
        }
        app.refresh_analysis();
        app
    }

    /// Mark session state for a debounced save (real folders only).
    fn mark_state_dirty(&mut self) {
        if self.state_path.is_some() {
            self.state_dirty_since = Some(Instant::now());
        }
    }

    /// Status line for a truncated session save. The drop
    /// policy is first-wins per section (queue in play
    /// order, playlists/bookmarks in stored order, recent
    /// most-recent-first), so over-cap tail entries are
    /// dropped on every save while the state stays over
    /// the cap — there is no rotation that would let them
    /// in later. Say exactly that instead of implying
    /// oldest-first eviction across the board.
    fn truncation_status(dropped: usize) -> String {
        format!(
            "Session saved with {dropped} entries dropped to fit the state size cap \
             (first entries kept; entries past the cap are dropped on every save)"
        )
    }

    fn save_state_now(&mut self) {
        self.state_dirty_since = None;
        if let Some(path) = &self.state_path {
            let state = persist::capture_with_bookmarks(
                &self.library,
                &self.playlists,
                &self.recent,
                &self.player,
                &self.preserved_bookmarks,
                &self.preserved_unknown_lines,
            );
            match persist::save_after_load_with_report(&state, path, self.state_load_failed) {
                Ok((persist::SaveOutcome::Saved, report)) => {
                    // Honest truncation notice, once per
                    // changed count: the state cap dropped
                    // entries rather than writing a file
                    // the next launch refuses. Wording
                    // states the first-wins policy exactly
                    // (see `truncation_status`).
                    let dropped = report.dropped_total();
                    if dropped != self.state_truncation_reported {
                        self.state_truncation_reported = dropped;
                        if dropped > 0 {
                            self.status = Self::truncation_status(dropped);
                        }
                    }
                }
                Ok((persist::SaveOutcome::SkippedLoadFailed, _)) => {
                    self.status = format!(
                        "Session not saved: {} was unreadable at startup and is left untouched for recovery",
                        path.display()
                    );
                }
                Err(e) => {
                    self.status = format!("Session save failed: {e}");
                }
            }
        }
    }

    fn state_tick(&mut self) {
        if let Some(since) = self.state_dirty_since {
            if since.elapsed() >= Duration::from_millis(800) {
                self.save_state_now();
            }
        }
    }

    fn selected_playlist(&mut self) -> usize {
        if self.playlists.is_empty() {
            self.playlists.push(Playlist::new("My Playlist"));
        }
        self.playlist_selected = self.playlist_selected.min(self.playlists.len() - 1);
        self.playlist_selected
    }

    /// Action chips under the view title. Indices match
    /// `action_labels`.
    fn action(&mut self, i: usize) {
        match i {
            0 => {
                if let Some(id) = self.selected {
                    self.play_track(id);
                } else {
                    self.status = "Select a track first.".into();
                }
            }
            1 => {
                if let Some(id) = self.selected {
                    self.player.enqueue(id, true);
                    self.status = format!(
                        "Play next: {}",
                        self.library.get(id).map(|t| t.title.as_str()).unwrap_or("")
                    );
                    self.mark_state_dirty();
                }
            }
            2 if self.view == View::Playlists => {
                if let Some(id) = self.selected {
                    let idx = self.selected_playlist();
                    let removed = self.playlists[idx].remove_all(id);
                    self.status = if removed > 0 {
                        format!("Removed from {}", self.playlists[idx].name)
                    } else {
                        "Track is not in this playlist.".into()
                    };
                    self.mark_state_dirty();
                }
            }
            2 => {
                if let Some(id) = self.selected {
                    let idx = self.selected_playlist();
                    if self.playlists[idx].add(id, false) {
                        self.status = format!(
                            "Added to {} ({} tracks)",
                            self.playlists[idx].name,
                            self.playlists[idx].track_ids.len()
                        );
                    } else {
                        self.status = format!("Already in {}", self.playlists[idx].name);
                    }
                    self.mark_state_dirty();
                } else {
                    self.status = "Select a track first.".into();
                }
            }
            3 => {
                let n = self.playlists.len() + 1;
                self.playlists.push(Playlist::new(format!("Playlist {n}")));
                self.playlist_selected = self.playlists.len() - 1;
                self.view = View::Playlists;
                self.scroll = 0;
                self.status =
                    "Playlist created - use Add to playlist from any view to fill it.".into();
                self.mark_state_dirty();
            }
            5 if self.view == View::Playlists => self.export_selected_playlist(PlaylistFormat::M3u),
            6 if self.view == View::Playlists => {
                self.export_selected_playlist(PlaylistFormat::Xspf)
            }
            4 if self.view == View::Playlists && !self.playlists.is_empty() => {
                self.playlist_selected = (self.playlist_selected + 1) % self.playlists.len();
                self.scroll = 0;
                self.selected = self.visible().first().map(|t| t.id);
                self.status = format!("Playlist: {}", self.playlists[self.playlist_selected].name);
            }
            _ => {}
        }
    }

    /// Export the selected playlist (Playlists-view chips) to
    /// a new file in the working directory: paths relative to
    /// it so the file stays portable, never overwriting an
    /// existing file (numeric suffix instead).
    fn export_selected_playlist(&mut self, format: PlaylistFormat) {
        if self.playlists.is_empty() {
            self.status = "No playlist to export yet.".into();
            return;
        }
        let idx = self.selected_playlist();
        let playlist = self.playlists[idx].clone();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let report = match format {
            PlaylistFormat::M3u => export_m3u(&playlist, &self.library, Some(&cwd)),
            PlaylistFormat::Pls => export_pls(&playlist, &self.library, Some(&cwd)),
            PlaylistFormat::Xspf => export_xspf(&playlist, &self.library, Some(&cwd)),
        };
        let stem: String = playlist
            .name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let stem = if stem.trim_matches('-').is_empty() {
            "playlist".to_string()
        } else {
            stem
        };
        let mut out = cwd.join(format!("{stem}.{}", format.extension()));
        let mut n = 1;
        while out.exists() {
            out = cwd.join(format!("{stem}-{n}.{}", format.extension()));
            n += 1;
        }
        self.status = match std::fs::write(&out, &report.text) {
            Ok(()) => format!(
                "Exported {} tracks to {}{}",
                report.written,
                out.display(),
                report.loss_summary()
            ),
            Err(e) => format!("Playlist export failed: {e}"),
        };
    }

    fn stats(&self) -> StatsMap {
        if self.demo {
            self.demo_stats.clone()
        } else {
            stats_from_recent(&self.library, &self.recent)
        }
    }

    fn smart_ids(&self) -> Vec<u64> {
        match self.smart.get(self.smart_selected) {
            Some(playlist) => playlist.evaluate(&self.library, &self.stats(), now_secs()),
            None => Vec::new(),
        }
    }

    /// Spectrogram/waveform for the analysis strip: decoded PCM of
    /// the current track when a real decodable file is playing,
    /// otherwise a clearly labeled synthetic demo signal.
    fn refresh_analysis(&mut self) {
        let mut pcm: Vec<f32> = Vec::new();
        let mut rate = 44_100u32;
        let mut label = "Demo signal (synthetic)".to_string();
        if !self.demo {
            if let Some(track) = self.player.current(&self.library).cloned() {
                if let Ok(mut decoder) = open_decoder(&track.path) {
                    if decoder.decodable() {
                        let format = decoder.format();
                        rate = format.sample_rate;
                        let max_frames = (rate as usize * 24).min(1_200_000);
                        let mut interleaved = Vec::new();
                        let mut chunk = Vec::new();
                        while interleaved.len() < max_frames * format.channels.max(1) as usize {
                            match decoder.read_frames(&mut chunk, 16_384) {
                                Ok(0) => break,
                                Ok(_) => interleaved.extend_from_slice(&chunk),
                                Err(_) => break,
                            }
                        }
                        if !interleaved.is_empty() {
                            pcm = downmix(&interleaved, format.channels.max(1) as usize);
                            label = format!("Decoded PCM · {}", track.title);
                        }
                    }
                }
            }
            if pcm.is_empty() {
                label = "No decodable PCM for current track".to_string();
            }
        }
        if pcm.is_empty() && self.demo {
            pcm = synthetic_pcm(12.0, rate);
        }
        if pcm.is_empty() {
            self.spec = None;
            self.spec_wave = Vec::new();
            self.spec_loud = None;
        } else {
            self.spec = Some(spectrogram(&pcm, rate, 2048, 0, 56, 220));
            self.spec_wave = waveform_buckets(&pcm, 220);
            self.spec_loud = Some(loudness(&pcm));
        }
        self.spec_label = label;
    }

    /// Settings rows: (i18n key, value label). Order is the
    /// keyboard/click order; `adjust_setting` uses same index.
    fn settings_rows(&self) -> Vec<(&'static str, String)> {
        let s = &self.player.settings;
        let on_off = |b: bool| self.locale.tr(if b { "on" } else { "off" }).to_string();
        vec![
            ("set_speed", format!("{:.2}x", s.playback_speed)),
            (
                "set_crossfade",
                if s.crossfade_secs <= 0.0 {
                    on_off(false)
                } else {
                    format!("{:.0}s", s.crossfade_secs)
                },
            ),
            ("set_gapless", on_off(s.gapless)),
            ("set_normalize", s.normalize.id().to_string()),
            (
                "set_eq",
                format!("{} {:?}", s.eq_preset.id(), s.eq_gains_db.map(|g| g as i32)),
            ),
            (
                "set_sleep",
                if s.sleep_timer_mins == 0 {
                    on_off(false)
                } else {
                    format!("{} min", s.sleep_timer_mins)
                },
            ),
            (
                "set_sub_lang",
                if s.subtitle_lang.is_empty() {
                    "-".into()
                } else {
                    s.subtitle_lang.clone()
                },
            ),
            ("set_sub_scale", format!("{}%", s.subtitle_scale_pct)),
            ("set_resume", on_off(s.resume_on_launch)),
            ("set_autoplay", on_off(s.autoplay_on_launch)),
            ("set_sink", s.output_sink.id().to_string()),
            ("set_seek_step", format!("{:.0}s", s.seek_step_secs)),
            // Display-only, honest: accent/density follow the
            // shared suite system settings (Shell/Explorer),
            // they are not Media-local preferences.
            ("set_accent", "Coral + teal (system)".to_string()),
            ("set_density", {
                let d = crabby_suite_ui::current_density();
                format!(
                    "{} - UI {}% - text {}% (system)",
                    d.preset_name(),
                    d.ui_scale_pct,
                    d.text_scale_pct
                )
            }),
        ]
    }

    /// Adjust settings row `i` by `dir` (+1/-1); applies to the
    /// player immediately and marks session state dirty.
    fn adjust_setting(&mut self, i: usize, dir: i32) {
        let mut s = self.player.settings.clone();
        match i {
            0 => s.playback_speed = ((s.playback_speed + dir as f32 * 0.25) * 4.0).round() / 4.0,
            1 => s.crossfade_secs += dir as f32,
            2 => s.gapless = !s.gapless,
            3 => {
                s.normalize = if dir >= 0 {
                    s.normalize.cycle()
                } else {
                    match s.normalize {
                        NormalizeMode::Off => NormalizeMode::Album,
                        NormalizeMode::Album => NormalizeMode::Track,
                        NormalizeMode::Track => NormalizeMode::Off,
                    }
                };
            }
            4 => {
                let p = if dir >= 0 {
                    s.eq_preset.cycle()
                } else {
                    EqPreset::ALL[(EqPreset::ALL
                        .iter()
                        .position(|x| *x == s.eq_preset)
                        .unwrap_or(0)
                        + EqPreset::ALL.len()
                        - 1)
                        % EqPreset::ALL.len()]
                };
                s.set_eq_preset(p);
            }
            5 => {
                const STEPS: [u32; 7] = [0, 5, 10, 15, 30, 45, 60];
                let pos = STEPS
                    .iter()
                    .position(|x| *x == s.sleep_timer_mins)
                    .unwrap_or(0) as i32;
                s.sleep_timer_mins = STEPS[(pos + dir).clamp(0, STEPS.len() as i32 - 1) as usize];
            }
            6 => {
                const LANGS: [&str; 6] = ["en", "fr", "de", "es", "ja", ""];
                let pos = LANGS
                    .iter()
                    .position(|x| *x == s.subtitle_lang)
                    .unwrap_or(0) as i32;
                s.subtitle_lang = LANGS[(pos + dir).rem_euclid(LANGS.len() as i32) as usize].into();
            }
            7 => {
                s.subtitle_scale_pct =
                    (s.subtitle_scale_pct as i32 + dir * 10).clamp(50, 200) as u16
            }
            8 => s.resume_on_launch = !s.resume_on_launch,
            9 => s.autoplay_on_launch = !s.autoplay_on_launch,
            10 => s.output_sink = s.output_sink.cycle(),
            11 => s.seek_step_secs += dir as f32 * 5.0,
            // Accent/density rows are display-only (system).
            12 | 13 => {
                self.status = "Accent and density follow system settings".into();
                return;
            }
            _ => return,
        }
        let label = self
            .settings_rows()
            .get(i)
            .map(|(k, _)| *k)
            .unwrap_or("settings");
        self.player.apply_settings(&self.library, s);
        let value = self
            .settings_rows()
            .get(i)
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        self.status = format!("{}: {value}", self.locale.tr(label));
        self.mark_state_dirty();
    }

    fn visible(&self) -> Vec<Track> {
        if self.view == View::Settings {
            return Vec::new();
        }
        let base: Vec<Track> = match self.view {
            View::Smart => self
                .smart_ids()
                .iter()
                .filter_map(|id| self.library.get(*id).cloned())
                .collect(),
            View::Playlists => self
                .playlists
                .get(
                    self.playlist_selected
                        .min(self.playlists.len().saturating_sub(1)),
                )
                .map(|pl| {
                    pl.track_ids
                        .iter()
                        .filter_map(|id| self.library.get(*id).cloned())
                        .collect()
                })
                .unwrap_or_default(),
            View::Recent => self
                .recent
                .ids()
                .iter()
                .filter_map(|id| self.library.get(*id).cloned())
                .collect(),
            _ => {
                let query = Query {
                    text: self.query.clone(),
                    kind: match self.view {
                        View::Songs => Some(MediaKind::Audio),
                        View::Videos => Some(MediaKind::Video),
                        _ => None,
                    },
                    sort: match self.view {
                        View::Albums => SortOrder::Album,
                        View::Artists => SortOrder::Artist,
                        _ => SortOrder::Title,
                    },
                    ..Query::default()
                };
                self.library.search(&query).into_iter().cloned().collect()
            }
        };
        if self.query.is_empty()
            || !matches!(self.view, View::Playlists | View::Recent | View::Smart)
        {
            return base;
        }
        let q = Query::text(self.query.clone());
        base.into_iter().filter(|t| q.matches(t)).collect()
    }

    /// Decoded video frame for the current track at the
    /// transport position, plus a label naming container/codec/
    /// frame. `None` when the current track is not a real,
    /// decodable video file.
    fn current_video_frame(&self) -> Option<(render::image::Image, String)> {
        let track = self.player.current(&self.library)?;
        if self.demo || track.kind != MediaKind::Video {
            return None;
        }
        let id = track.id;
        let path = track.path.clone();
        {
            let mut cache = self.video_dec.borrow_mut();
            if cache.as_ref().map(|(cid, _)| *cid) != Some(id) {
                *cache = open_video(&path).ok().map(|dec| (id, dec));
            }
        }
        let cache = self.video_dec.borrow();
        let (_, dec) = cache.as_ref()?;
        if !dec.info().decodable {
            return None;
        }
        let index = dec.frame_at_time(self.player.position_secs);
        {
            let frame_cache = self.video_frame.borrow();
            if let Some((cid, cindex, img, label)) = frame_cache.as_ref() {
                if *cid == id && *cindex == index {
                    return Some((img.clone(), label.clone()));
                }
            }
        }
        let img = dec.decode_frame(index).ok()?;
        let info = dec.info();
        let label = format!(
            "{} {} - {}x{} - frame {}/{} - {:.2} fps",
            info.container,
            info.codec,
            info.width,
            info.height,
            index + 1,
            info.frame_count,
            info.fps
        );
        *self.video_frame.borrow_mut() = Some((id, index, img.clone(), label.clone()));
        Some((img, label))
    }

    /// Why the current video track shows no frames, when it is a
    /// real video file whose codec is indexed-only.
    fn current_video_gap(&self) -> Option<String> {
        let track = self.player.current(&self.library)?;
        if self.demo || track.kind != MediaKind::Video {
            return None;
        }
        let id = track.id;
        let path = track.path.clone();
        let mut cache = self.video_dec.borrow_mut();
        if cache.as_ref().map(|(cid, _)| *cid) != Some(id) {
            *cache = open_video(&path).ok().map(|dec| (id, dec));
        }
        let (_, dec) = cache.as_ref()?;
        if dec.info().decodable {
            return None;
        }
        // Matroska/WebM and MP4: show the real demuxed track
        // list and duration above the honest decode-status
        // line.
        let summary = dec
            .info()
            .matroska
            .as_ref()
            .map(|mkv| mkv.summary_lines())
            .or_else(|| dec.info().mp4.as_ref().map(|mp4| mp4.summary_lines()));
        if let Some(mut lines) = summary {
            if lines.len() > 9 {
                let hidden = lines.len() - 9;
                lines.truncate(9);
                lines.push(format!("... and {hidden} more line(s)"));
            }
            if let Some(reason) = &dec.info().unsupported_reason {
                lines.push(reason.clone());
            }
            return Some(lines.join("\n"));
        }
        dec.info().unsupported_reason.clone()
    }

    /// Active subtitle cue text at the transport position,
    /// from a sidecar file or an embedded Matroska track
    /// (extracted from the media file's Clusters, cached).
    fn current_cue(&self) -> Option<String> {
        let track = self.player.current(&self.library)?;
        let active = self.player.subtitles.active?;
        let sub = track.subtitles.get(active)?;
        let key = (track.id, active);
        {
            let mut cache = self.cue_sheet.borrow_mut();
            if cache.as_ref().map(|(id, idx, _)| (*id, *idx)) != Some(key) {
                let sheet = match &sub.path {
                    // Capped sidecar read (16 MiB, regular
                    // files only) inside CueSheet::load.
                    Some(_) => CueSheet::load(sub)?,
                    None => load_embedded_cues(&track.path, sub)?,
                };
                *cache = Some((key.0, key.1, sheet));
            }
        }
        let cache = self.cue_sheet.borrow();
        let (_, _, sheet) = cache.as_ref()?;
        sheet
            .cue_at(self.player.position_secs)
            .map(|cue| cue.text.clone())
    }

    /// Truncation notice for the active subtitle sheet, when
    /// the cached sheet is the current track's active track
    /// and a cap dropped cues/text. Surfaced in the now-bar
    /// subtitle label, the subtitle panel and the CC status
    /// so a capped sheet is never presented as complete.
    fn cue_truncation_notice(&self) -> Option<String> {
        let track = self.player.current(&self.library)?;
        let active = self.player.subtitles.active?;
        let cache = self.cue_sheet.borrow();
        let (id, idx, sheet) = cache.as_ref()?;
        if (*id, *idx) != (track.id, active) {
            return None;
        }
        sheet.truncation_notice()
    }

    /// Active lyric line at the transport position (synced
    /// sheets), or the first line of a plain sheet. Sidecar
    /// first, embedded tags as fallback; cached per track.
    fn current_lyric(&self) -> Option<String> {
        let track = self.player.current(&self.library)?;
        {
            let mut cache = self.lyrics_cache.borrow_mut();
            if cache.as_ref().map(|(id, _)| *id) != Some(track.id) {
                let sheet = if track.path.as_os_str().is_empty() {
                    None
                } else {
                    load_lyrics_for_track(&track.path)
                };
                *cache = Some((track.id, sheet));
            }
        }
        let cache = self.lyrics_cache.borrow();
        let (_, sheet) = cache.as_ref()?;
        let sheet = sheet.as_ref()?;
        let line = if sheet.is_synced() {
            sheet
                .active_index(self.player.position_secs)
                .and_then(|i| sheet.lines.get(i))
                .map(|l| l.text.clone())
        } else {
            sheet.lines.first().map(|l| l.text.clone())
        };
        // A capped lyric sheet says so next to the line it
        // shows, instead of looking complete.
        match (line, sheet.truncation_notice()) {
            (Some(line), Some(notice)) => Some(format!("{line}  [{notice}]")),
            (line, _) => line,
        }
    }

    fn play_track(&mut self, id: u64) {
        let ids: Vec<u64> = self.visible().iter().map(|t| t.id).collect();
        if let Some(idx) = ids.iter().position(|t| *t == id) {
            self.player
                .play_queue(&self.library, ids, idx, &mut self.recent, now_secs());
            self.selected = Some(id);
            self.refresh_analysis();
            self.status = format!(
                "Playing: {}",
                self.library.get(id).map(|t| t.title.as_str()).unwrap_or("")
            );
            self.mark_state_dirty();
        }
    }
}

// ---------- layout ----------
/// Effective text scale: UI scale and text scale compose in
/// `text()`, so spacing derived from it tracks both sliders.
fn scale_s() -> f32 {
    crabby_suite_ui::current_density()
        .text()
        .max(crabby_suite_ui::current_density().ui())
}
/// Layout geometry scale: grows sub-linearly (sqrt) so chrome
/// keeps fitting the fixed logical window while text grows
/// linearly with `scale_s()`. Exactly 1.0 at 100% scale, so the
/// canonical 100% layout is unchanged (issue #11).
fn layout_s() -> f32 {
    scale_s().max(0.25).sqrt()
}
/// Headless render geometry for a UI-scale percent: logical
/// window stays 1280x800, framebuffer (physical px) and the
/// painter scale grow with the percent, mirroring a HiDPI
/// window at that display scale. 100% is the historical size.
#[cfg(test)]
fn render_dimensions(ui_scale_pct: u16) -> (u32, u32, f32) {
    render_dimensions_for((1280, 800), ui_scale_pct)
}
/// Framebuffer size for a logical window at a UI-scale percent.
fn render_dimensions_for(logical: (u32, u32), ui_scale_pct: u16) -> (u32, u32, f32) {
    let scale = ui_scale_pct as f32 / 100.0;
    (
        (logical.0 as f32 * scale).round() as u32,
        (logical.1 as f32 * scale).round() as u32,
        scale,
    )
}
/// Strict `CRABBY_MEDIA_RENDER_SIZE` parse: exactly
/// `<digits>x<digits>`, no spaces/signs/leading zeros, within
/// sane window bounds. Anything else is refused, never guessed.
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
/// Density-scaled (was const 52.0 at 100%).
fn title_h() -> f32 {
    52.0 * layout_s()
}
/// Sidebar width adapts to window width: compact on laptop
/// widths, roomier on desktop, canonical 216 at 1280.
fn side_w_for(w: f32) -> f32 {
    let base = if w >= 2000.0 {
        248.0
    } else if w < 1100.0 {
        184.0
    } else {
        216.0
    };
    base * layout_s()
}
fn right_w() -> f32 {
    264.0 * layout_s()
}
fn right_w_for(w: f32) -> f32 {
    if w >= 2000.0 {
        324.0 * layout_s()
    } else {
        right_w()
    }
}
/// Inset between window edge / panes and floating surfaces.
fn float_margin() -> f32 {
    crabby_suite_ui::density_metrics()
        .space_md
        .max(10.0 * layout_s())
}
fn now_h() -> f32 {
    118.0 * layout_s()
}
/// Density-scaled nav row height (34px at 100%).
fn nav_row_h() -> f32 {
    34.0 * layout_s()
}
/// Density-scaled (was const 42.0 at 100%).
fn row_h() -> f32 {
    42.0 * layout_s()
}
/// Pill height: text inside grows linearly, so the pill tracks
/// layout scale with a floor from the scaled glyph size.
fn pill_h() -> f32 {
    20.0 * layout_s()
}
fn pill_w(text: &Text, label: &str) -> f32 {
    text.width(label, 11.0) + 18.0 * layout_s()
}
/// Action-chip height (control metric, capped to layout scale
/// so chips never swallow the column header at 150%).
fn chip_h() -> f32 {
    (crabby_suite_ui::density_metrics().control_h * 0.82).min(34.0 * layout_s())
}

fn right_panel(w: f32) -> Option<Rect> {
    if w >= 1080.0 {
        Some(Rect::new(
            w - right_w_for(w),
            title_h(),
            right_w_for(w),
            0.0,
        ))
    } else {
        None
    }
}
/// Full right-pane rect (inset card), shared by draw/click.
fn right_rect(w: f32, h: f32) -> Option<Rect> {
    right_panel(w).map(|r| {
        let m = float_margin() * 0.8;
        Rect::new(
            r.x() + m * 0.5,
            title_h() + m,
            r.width() - m * 1.5,
            h - title_h() - now_h() - m,
        )
    })
}
/// Main content card: inset from sidebar/right pane/player so
/// its rounded corners clip against the window background.
/// Every draw/click path derives from this one rect.
fn main_rect(w: f32, h: f32) -> Rect {
    let right = if right_panel(w).is_some() {
        right_w_for(w)
    } else {
        0.0
    };
    let m = float_margin() * 0.8;
    Rect::new(
        side_w_for(w) + m,
        title_h() + m,
        w - side_w_for(w) - right - m * 1.5,
        h - title_h() - now_h() - m,
    )
}
/// Library featured-albums strip height (0 when not shown).
fn hero_h(view: View, query_empty: bool, main: Rect) -> f32 {
    if view == View::Library && query_empty && main.width() >= 620.0 && main.height() >= 430.0 {
        104.0 * layout_s()
    } else {
        0.0
    }
}
fn hero_rect(main: Rect) -> Rect {
    Rect::new(
        main.x() + 24.0 * layout_s(),
        main.y() + 78.0 * layout_s() + chip_h() + 14.0 * layout_s(),
        main.width() - 48.0 * layout_s(),
        hero_h(View::Library, true, main),
    )
}
/// Column-header baseline: below chips (+ hero) at any scale.
fn head_y_for(main: Rect, hero: f32) -> f32 {
    main.y()
        + 78.0 * layout_s()
        + chip_h()
        + 18.0 * layout_s()
        + hero
        + if hero > 0.0 { 14.0 * layout_s() } else { 0.0 }
}
fn rows_top_for(main: Rect, hero: f32) -> f32 {
    head_y_for(main, hero) + 12.0 * layout_s()
}

/// Action chip labels for the current view (see `App::action`).
fn action_labels(locale: Locale, view: View) -> Vec<&'static str> {
    if view == View::Playlists {
        vec![
            locale.tr("play"),
            locale.tr("play_next"),
            locale.tr("remove"),
            locale.tr("new_playlist"),
            locale.tr("next_playlist"),
            "Export M3U",
            "Export XSPF",
        ]
    } else {
        vec![
            locale.tr("play"),
            locale.tr("play_next"),
            locale.tr("add_to_playlist"),
            locale.tr("new_playlist"),
        ]
    }
}
fn action_chip_rect(main: Rect, i: usize) -> Rect {
    // Chip widths stay fixed: labels still fit at 150% (checked
    // in the scale renders) and growing them would push the
    // last Playlists chip out of the main column.
    // Seven Playlists chips share the row; widths trimmed so
    // the export chips stay inside the main column at 1280.
    let widths = [60.0f32, 88.0, 118.0, 108.0, 108.0, 100.0, 104.0];
    let mut x = main.x() + 24.0 * layout_s();
    for w in &widths[..i] {
        x += w + 8.0;
    }
    Rect::new(x, main.y() + 78.0 * layout_s(), widths[i], chip_h())
}
/// Unified command-toolbar pill group enclosing the action
/// chips (drawn behind them; chips keep their hit rects).
fn command_toolbar_rect(main: Rect, count: usize) -> Rect {
    if count == 0 {
        return Rect::new(
            main.x() + 18.0 * layout_s(),
            main.y() + 72.0 * layout_s(),
            0.0,
            0.0,
        );
    }
    let first = action_chip_rect(main, 0);
    let last = action_chip_rect(main, count - 1);
    let pad = 6.0 * layout_s();
    Rect::new(
        first.x() - pad,
        first.y() - pad,
        last.right() - first.x() + pad * 2.0,
        chip_h() + pad * 2.0,
    )
}
fn nav_rect_for(w: f32, i: usize) -> Rect {
    Rect::new(
        12.0 * layout_s(),
        title_h() + 56.0 * layout_s() + i as f32 * (nav_row_h() + 6.0 * layout_s()),
        side_w_for(w) - 24.0 * layout_s(),
        nav_row_h(),
    )
}
fn titlebar_control_h() -> f32 {
    (crabby_suite_ui::density_metrics().control_h * 0.9).min(36.0 * layout_s())
}
fn theme_seg_rect(w: f32, i: usize) -> Rect {
    let v = layout_s();
    let h = titlebar_control_h();
    Rect::new(
        w - 222.0 * v + i as f32 * 76.0 * v,
        (title_h() - h) / 2.0,
        70.0 * v,
        h,
    )
}
/// Titlebar command pill: fully rounded search field, width
/// adapts (252 canonical, wider on desktop, never under the
/// logo/title cluster on narrow windows).
fn search_rect(w: f32) -> Rect {
    let v = layout_s();
    let h = titlebar_control_h();
    let width = (w * 0.24).clamp(200.0 * v, 430.0 * v);
    Rect::new(
        w - 222.0 * v - 16.0 * v - width,
        (title_h() - h) / 2.0,
        width,
        h,
    )
}
/// Floating player bar: inset from every window edge with
/// rounded clipped corners, in all themes. All transport /
/// progress / volume / CC geometry derives from this rect.
fn player_bar_rect(w: f32, h: f32) -> Rect {
    let m = float_margin();
    Rect::new(m, h - now_h() + m * 0.55, w - m * 2.0, now_h() - m * 1.1)
}
fn transport_cx(w: f32) -> f32 {
    w / 2.0 + 30.0 * layout_s()
}
fn transport_cy(h: f32) -> f32 {
    // Window width only affects x; y derives from the bar.
    player_bar_rect(1280.0, h).y() + 34.0 * layout_s()
}
fn play_rect(w: f32, h: f32) -> Rect {
    let v = layout_s();
    Rect::new(
        transport_cx(w) - 25.0 * v,
        transport_cy(h) - 25.0 * v,
        50.0 * v,
        50.0 * v,
    )
}
fn progress_rect(w: f32, h: f32) -> Rect {
    // Adaptive width, capped so the track never runs under the
    // volume/subtitle cluster (right 300px) at any width/scale.
    let bar = player_bar_rect(w, h);
    let max_w = (w - 300.0 * layout_s() - 24.0 * layout_s()) - (transport_cx(w) - 320.0);
    let width = (w * 0.34).clamp(280.0, 640.0).min(max_w.max(200.0));
    Rect::new(
        transport_cx(w) - width / 2.0,
        bar.y() + 64.0 * layout_s(),
        width,
        14.0 * layout_s(),
    )
}
/// Right-cluster origin (subtitles/volume) inside the bar.
fn cluster_x(w: f32) -> f32 {
    player_bar_rect(w, 800.0).right() - 288.0 * layout_s()
}
fn volume_hit_rect(w: f32, h: f32) -> Rect {
    let v = layout_s();
    Rect::new(
        cluster_x(w) + 40.0 * v,
        player_bar_rect(w, h).y() + 42.0 * v,
        120.0 * v,
        24.0 * v,
    )
}
fn mute_hit_rect(w: f32, h: f32) -> Rect {
    let v = layout_s();
    Rect::new(
        cluster_x(w),
        player_bar_rect(w, h).y() + 40.0 * v,
        36.0 * v,
        28.0 * v,
    )
}
fn cc_hit_rect(w: f32, h: f32) -> Rect {
    let v = layout_s();
    Rect::new(
        cluster_x(w),
        player_bar_rect(w, h).y() + 8.0 * v,
        150.0 * v,
        28.0 * v,
    )
}

// ---------- album/artist cards ----------
/// One album or artist card group over the visible tracks.
struct MediaCardGroup {
    title: String,
    subtitle: String,
    ids: Vec<u64>,
    secs: f64,
    unknown: usize,
}

/// Group visible tracks into album (title=album,
/// subtitle=artist) or artist (title=artist,
/// subtitle="N albums") cards, preserving visible order so
/// search/sort behaviour is unchanged.
fn group_media_cards(view: View, visible: &[Track]) -> Vec<MediaCardGroup> {
    let mut groups: Vec<MediaCardGroup> = Vec::new();
    let mut album_names: Vec<Vec<String>> = Vec::new();
    for track in visible {
        let (title, subtitle) = if view == View::Artists {
            (track.display_artist(), "")
        } else {
            (track.display_album(), track.display_artist())
        };
        let pos = groups
            .iter()
            .position(|g| g.title == title && (view == View::Artists || g.subtitle == subtitle));
        let idx = match pos {
            Some(i) => i,
            None => {
                groups.push(MediaCardGroup {
                    title: title.to_string(),
                    subtitle: subtitle.to_string(),
                    ids: Vec::new(),
                    secs: 0.0,
                    unknown: 0,
                });
                album_names.push(Vec::new());
                groups.len() - 1
            }
        };
        groups[idx].ids.push(track.id);
        match track.duration_secs {
            Some(d) => groups[idx].secs += d,
            None => groups[idx].unknown += 1,
        }
        let album = track.display_album();
        if !album_names[idx].iter().any(|a| a == album) {
            album_names[idx].push(album.to_string());
        }
    }
    if view == View::Artists {
        for (group, names) in groups.iter_mut().zip(&album_names) {
            group.subtitle = format!(
                "{} album{}",
                names.len(),
                if names.len() == 1 { "" } else { "s" }
            );
        }
    }
    groups
}

/// Responsive card-grid geometry: (cols, card_w, card_h, gap,
/// max_visible). Columns grow with width (laptop 4, desktop
/// up to 8); card height is cover tile + meta block, capped
/// to the available height so a row never clips the player.
fn card_grid_layout(main: Rect, panel_h: f32, count: usize) -> (f32, usize, f32, f32, f32, usize) {
    let v = layout_s();
    let top = rows_top_for(main, 0.0);
    let gap = crabby_suite_ui::density_metrics().card_gap.max(12.0 * v);
    let avail_w = (main.width() - 48.0 * v).max(120.0);
    let cols = (((avail_w + gap) / (164.0 * v + gap)).floor() as usize)
        .clamp(1, 8)
        .min(count.max(1));
    let card_w = (avail_w - gap * (cols as f32 - 1.0)) / cols as f32;
    let avail_h = (main.bottom() - panel_h - 12.0 * v - top).max(120.0);
    let card_h = (card_w - 24.0 * v + 68.0 * v).min(avail_h);
    let rows = (((avail_h + gap) / (card_h + gap)).floor() as usize).max(1);
    (top, cols, card_w, card_h, gap, rows * cols)
}

fn card_rect(main: Rect, top: f32, i: usize, cols: usize, cw: f32, ch: f32, gap: f32) -> Rect {
    Rect::new(
        main.x() + 24.0 * layout_s() + (i % cols) as f32 * (cw + gap),
        top + (i / cols) as f32 * (ch + gap),
        cw,
        ch,
    )
}

/// Featured-album hero card rect (Library strip).
fn hero_card_rect(main: Rect, i: usize, count: usize) -> Rect {
    let v = layout_s();
    let hero = hero_rect(main);
    let gap = 12.0 * v;
    let count = count.max(1);
    let cw = (hero.width() - gap * (count as f32 - 1.0)) / count as f32;
    Rect::new(
        hero.x() + i as f32 * (cw + gap),
        hero.y() + 22.0 * v,
        cw,
        hero.height() - 22.0 * v,
    )
}

/// Deterministic cover gradient for a card title (stable
/// across frames; no per-frame allocation or decode).
fn cover_gradient(title: &str) -> (Color, Color) {
    let mut hash: u32 = 0x811c_9dc5;
    for b in title.bytes() {
        hash = (hash ^ b as u32).wrapping_mul(0x0100_0193);
    }
    let bases = [
        TEAL_DEEP,
        NAVY,
        CRAB.lerp(NAVY, 0.35),
        Color::rgb(0x4a, 0x35, 0x7d),
        Color::rgb(0x9a, 0x62, 0x14),
        Color::rgb(0x1c, 0x63, 0x4a),
        Color::rgb(0x7d, 0x2e, 0x4f),
        Color::rgb(0x1d, 0x4e, 0x6e),
    ];
    let base = bases[(hash % bases.len() as u32) as usize];
    (
        base.lerp(Color::WHITE, 0.20),
        base.lerp(Color::BLACK, 0.28).lerp(TEAL_DEEP, 0.18),
    )
}

// ---------- icons (vector, no emoji) ----------
fn crab_mark(p: &mut Painter, cx: f32, cy: f32, s: f32) {
    // Legs
    for (dx, dy) in [(-1.0, 0.55), (-1.05, 0.15), (1.0, 0.55), (1.05, 0.15)] {
        p.line(
            Point::new(cx + dx * s * 0.55, cy + dy * s * 0.4),
            Point::new(cx + dx * s, cy + dy * s + s * 0.28),
            s * 0.14,
            CRAB,
        );
    }
    // Claws
    p.circle(Point::new(cx - s * 0.85, cy - s * 0.55), s * 0.34, CRAB);
    p.circle(Point::new(cx + s * 0.85, cy - s * 0.55), s * 0.34, CRAB);
    // Body
    p.rounded_rect(
        Rect::new(cx - s * 0.72, cy - s * 0.48, s * 1.44, s * 0.96),
        s * 0.48,
        CRAB,
    );
    // Eyes
    p.circle(
        Point::new(cx - s * 0.28, cy - s * 0.12),
        s * 0.11,
        Color::WHITE,
    );
    p.circle(
        Point::new(cx + s * 0.28, cy - s * 0.12),
        s * 0.11,
        Color::WHITE,
    );
}

fn icon_note(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.circle(Point::new(cx - s * 0.32, cy + s * 0.42), s * 0.30, color);
    p.circle(Point::new(cx + s * 0.42, cy + s * 0.28), s * 0.30, color);
    p.line(
        Point::new(cx - s * 0.05, cy + s * 0.42),
        Point::new(cx - s * 0.05, cy - s * 0.55),
        s * 0.16,
        color,
    );
    p.line(
        Point::new(cx + s * 0.68, cy + s * 0.28),
        Point::new(cx + s * 0.68, cy - s * 0.68),
        s * 0.16,
        color,
    );
    p.line(
        Point::new(cx - s * 0.05, cy - s * 0.55),
        Point::new(cx + s * 0.68, cy - s * 0.68),
        s * 0.22,
        color,
    );
}

fn icon_film(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    let r = Rect::new(cx - s * 0.75, cy - s * 0.55, s * 1.5, s * 1.1);
    p.border(r, 3.0, 1.6, color);
    p.polygon(
        &[
            Point::new(cx - s * 0.22, cy - s * 0.32),
            Point::new(cx - s * 0.22, cy + s * 0.32),
            Point::new(cx + s * 0.38, cy),
        ],
        color,
    );
}

fn icon_disc(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.circle_border(Point::new(cx, cy), s * 0.72, 1.8, color);
    p.circle(Point::new(cx, cy), s * 0.20, color);
}

fn icon_person(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.circle(Point::new(cx, cy - s * 0.38), s * 0.34, color);
    p.rounded_rect(
        Rect::new(cx - s * 0.55, cy + s * 0.12, s * 1.1, s * 0.62),
        s * 0.3,
        color,
    );
}

fn icon_list(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    for i in 0..3 {
        let y = cy - s * 0.5 + i as f32 * s * 0.5;
        p.circle(Point::new(cx - s * 0.62, y), s * 0.13, color);
        p.line(
            Point::new(cx - s * 0.32, y),
            Point::new(cx + s * 0.72, y),
            s * 0.16,
            color,
        );
    }
}

fn icon_clock(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.circle_border(Point::new(cx, cy), s * 0.72, 1.8, color);
    p.line(
        Point::new(cx, cy),
        Point::new(cx, cy - s * 0.45),
        1.8,
        color,
    );
    p.line(
        Point::new(cx, cy),
        Point::new(cx + s * 0.35, cy),
        1.8,
        color,
    );
}

fn icon_play(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.polygon(
        &[
            Point::new(cx - s * 0.42, cy - s * 0.62),
            Point::new(cx - s * 0.42, cy + s * 0.62),
            Point::new(cx + s * 0.68, cy),
        ],
        color,
    );
}

fn icon_pause(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.rounded_rect(
        Rect::new(cx - s * 0.52, cy - s * 0.62, s * 0.36, s * 1.24),
        2.0,
        color,
    );
    p.rounded_rect(
        Rect::new(cx + s * 0.16, cy - s * 0.62, s * 0.36, s * 1.24),
        2.0,
        color,
    );
}

fn icon_next(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color, flip: bool) {
    let d = if flip { -1.0 } else { 1.0 };
    p.polygon(
        &[
            Point::new(cx - d * s * 0.62, cy - s * 0.58),
            Point::new(cx - d * s * 0.62, cy + s * 0.58),
            Point::new(cx + d * s * 0.28, cy),
        ],
        color,
    );
    p.rounded_rect(
        Rect::new(
            cx + d * s * 0.38 - s * 0.09,
            cy - s * 0.58,
            s * 0.18,
            s * 1.16,
        ),
        2.0,
        color,
    );
}

fn icon_shuffle(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.line(
        Point::new(cx - s * 0.8, cy - s * 0.45),
        Point::new(cx + s * 0.45, cy + s * 0.45),
        1.8,
        color,
    );
    p.line(
        Point::new(cx - s * 0.8, cy + s * 0.45),
        Point::new(cx + s * 0.45, cy - s * 0.45),
        1.8,
        color,
    );
    for dy in [-0.45, 0.45] {
        p.polygon(
            &[
                Point::new(cx + s * 0.42, cy + dy * s - s * 0.22),
                Point::new(cx + s * 0.42, cy + dy * s + s * 0.22),
                Point::new(cx + s * 0.85, cy + dy * s),
            ],
            color,
        );
    }
}

fn icon_repeat(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.circle_border(Point::new(cx, cy), s * 0.58, 1.8, color);
    p.polygon(
        &[
            Point::new(cx + s * 0.30, cy - s * 0.88),
            Point::new(cx + s * 0.92, cy - s * 0.52),
            Point::new(cx + s * 0.34, cy - s * 0.22),
        ],
        color,
    );
}

fn icon_volume(p: &mut Painter, cx: f32, cy: f32, s: f32, color: Color) {
    p.polygon(
        &[
            Point::new(cx - s * 0.75, cy - s * 0.25),
            Point::new(cx - s * 0.35, cy - s * 0.25),
            Point::new(cx + s * 0.15, cy - s * 0.65),
            Point::new(cx + s * 0.15, cy + s * 0.65),
            Point::new(cx - s * 0.35, cy + s * 0.25),
            Point::new(cx - s * 0.75, cy + s * 0.25),
        ],
        color,
    );
    p.line(
        Point::new(cx + s * 0.38, cy - s * 0.38),
        Point::new(cx + s * 0.62, cy),
        1.8,
        color,
    );
    p.line(
        Point::new(cx + s * 0.62, cy),
        Point::new(cx + s * 0.38, cy + s * 0.38),
        1.8,
        color,
    );
}

fn pill(p: &mut Painter, text: &Text, label: &str, x: f32, y: f32, fill: Color, fg: Color) -> f32 {
    let v = layout_s();
    let w = pill_w(text, label);
    let h = pill_h();
    p.rounded_rect(Rect::new(x, y, w, h), h / 2.0, fill);
    text.draw(p, label, x + 9.0 * v, y + h / 2.0 + 4.5 * v, 11.0, fg);
    w
}

// ---------- drawing ----------
fn draw(app: &App, text: &Text, fb: &mut Framebuffer, w: f32, h: f32, scale: f32) {
    let t = &app.theme;
    let glass = t.is_glass();
    let dark = t.is_dark();
    let mp = media_palette(t.kind);
    let mut p = Painter::new(fb);
    p.set_scale(scale);

    // Background: paper (light), teal-tinted navy (dark),
    // deep teal-navy gradient + teal/coral glow (glass).
    if glass {
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, mp.bg_top, mp.bg_bottom);
        p.circle(
            Point::new(w * 0.84, h * 0.14),
            190.0,
            mp.teal.with_alpha(38),
        );
        p.circle(Point::new(w * 0.10, h * 0.90), 140.0, CRAB.with_alpha(26));
        p.circle(
            Point::new(w * 0.52, h * 0.98),
            170.0,
            mp.teal.with_alpha(22),
        );
    } else if dark {
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, mp.bg_top, mp.bg_bottom);
        p.circle(
            Point::new(w * 0.88, h * 0.10),
            150.0,
            mp.teal.with_alpha(16),
        );
    } else {
        p.rounded_rect_gradient(Rect::new(0.0, 0.0, w, h), 0.0, mp.bg_top, mp.bg_bottom);
    }
    let (ink, muted, line_c) = (mp.ink, mp.muted, mp.line);

    draw_titlebar(app, text, &mut p, w);
    draw_sidebar(app, text, &mut p, w, h, glass);

    // Main content card (rounded, clipped corners).
    let main = main_rect(w, h);
    let rad = card_radius();
    p.rounded_rect(
        Rect::new(main.x(), main.y() + 3.0, main.width(), main.height()),
        rad,
        mp.shadow,
    );
    // Content surface is opaque-enough by design (Glass rule);
    // a flat fill avoids a full-pane blur pass per frame.
    p.rounded_rect(main, rad, mp.content);
    p.border(main, rad, 1.0, line_c);
    draw_main(app, text, &mut p, main, ink, muted, line_c, dark);

    if let Some(right) = right_rect(w, h) {
        p.rounded_rect(
            Rect::new(right.x(), right.y() + 3.0, right.width(), right.height()),
            rad,
            mp.shadow,
        );
        if glass {
            p.glass_panel(right, rad, mp.sidebar, 6.0);
        } else if dark {
            p.rounded_rect(right, rad, mp.sidebar);
        } else {
            p.rounded_rect(
                right,
                rad,
                Color::rgb(0xf1, 0xe9, 0xda).lerp(TEAL_DEEP, 0.05),
            );
        }
        p.border(right, rad, 1.0, line_c);
        draw_right(app, text, &mut p, right, ink, muted, line_c, dark);
    }

    draw_nowbar(app, text, &mut p, w, h, ink, muted, line_c, dark, glass);
}

fn draw_titlebar(app: &App, text: &Text, p: &mut Painter, w: f32) {
    let v = layout_s();
    let mp = media_palette(app.theme.kind);
    p.rounded_rect_gradient(
        Rect::new(0.0, 0.0, w, title_h()),
        0.0,
        mp.chrome,
        mp.chrome_bottom,
    );
    // Small crab mark (16-20px), no app-icon tile.
    crab_mark(p, 26.0 * v, title_h() / 2.0, 9.5 * v);
    text.draw(
        p,
        "Crabby Media",
        46.0 * v,
        title_h() / 2.0 + 7.0 * v,
        17.0,
        Color::WHITE,
    );
    if app.demo {
        pill(
            p,
            text,
            app.locale.tr("demo"),
            46.0 * v + text.width("Crabby Media", 17.0) + 12.0 * v,
            (title_h() - pill_h()) / 2.0,
            CRAB,
            Color::WHITE,
        );
    }
    // Search command pill (fully rounded, suite tokens).
    let sr = search_rect(w);
    let sr_rad = sr.height() / 2.0;
    p.rounded_rect(sr, sr_rad, Color::WHITE.with_alpha(24));
    p.border(
        sr,
        sr_rad,
        if app.search_focus { 2.0 } else { 1.0 },
        if app.search_focus {
            mp.teal
        } else {
            Color::WHITE.with_alpha(52)
        },
    );
    // magnifier
    p.circle_border(
        Point::new(sr.x() + 16.0 * v, sr.center().y - 1.0 * v),
        6.0 * v,
        1.8,
        Color::WHITE.with_alpha(190),
    );
    p.line(
        Point::new(sr.x() + 20.5 * v, sr.center().y + 3.5 * v),
        Point::new(sr.x() + 25.0 * v, sr.center().y + 8.0 * v),
        1.8,
        Color::WHITE.with_alpha(190),
    );
    if app.query.is_empty() {
        // Fitted: the placeholder outgrows the field at 150%.
        text.draw_fit(
            p,
            if app.search_focus {
                app.locale.tr("search_focus")
            } else if v > 1.05 {
                app.locale.tr("search_short")
            } else {
                app.locale.tr("search")
            },
            sr.x() + 34.0 * v,
            sr.center().y + 4.5 * v,
            13.0,
            sr.width() - 42.0 * v,
            Color::WHITE.with_alpha(95),
        );
    } else {
        text.draw_fit(
            p,
            &app.query,
            sr.x() + 34.0 * v,
            sr.center().y + 4.5 * v,
            13.0,
            sr.width() - 42.0 * v,
            Color::WHITE,
        );
    }
    // Theme segmented control: one pill track, pill thumb.
    let seg_first = theme_seg_rect(w, 0);
    let seg_last = theme_seg_rect(w, 2);
    let seg_track = Rect::new(
        seg_first.x() - 4.0 * v,
        seg_first.y() - 4.0 * v,
        seg_last.right() - seg_first.x() + 8.0 * v,
        seg_first.height() + 8.0 * v,
    );
    p.rounded_rect(
        seg_track,
        seg_track.height() / 2.0,
        Color::WHITE.with_alpha(16),
    );
    p.border(
        seg_track,
        seg_track.height() / 2.0,
        1.0,
        Color::WHITE.with_alpha(40),
    );
    for (i, (label, kind)) in [
        (app.locale.tr("light"), ThemeKind::Light),
        (app.locale.tr("dark"), ThemeKind::Dark),
        (app.locale.tr("glass"), ThemeKind::Glass),
    ]
    .iter()
    .enumerate()
    {
        let r = theme_seg_rect(w, i);
        let active = app.theme.kind == *kind;
        if active {
            suite::button_surface(
                p,
                r,
                suite::Btn::Accent,
                &suite::palette(app.theme.kind),
                suite::BtnState::default(),
            );
        } else {
            p.rounded_rect(r, r.height() / 2.0, Color::WHITE.with_alpha(10));
        }
        let tw = text.width(label, 12.5);
        text.draw(
            p,
            label,
            r.x() + (r.width() - tw) / 2.0,
            r.center().y + 4.5 * v,
            12.5,
            if active {
                Color::WHITE
            } else {
                Color::WHITE.with_alpha(200)
            },
        );
    }
}

fn draw_sidebar(app: &App, text: &Text, p: &mut Painter, w: f32, h: f32, glass: bool) {
    let v = layout_s();
    let mp = media_palette(app.theme.kind);
    let side = Rect::new(0.0, title_h(), side_w_for(w), h - title_h() - now_h());
    if glass {
        p.glass_panel(side, 0.0, mp.sidebar, 6.0);
    } else {
        p.rounded_rect_gradient(side, 0.0, mp.sidebar, mp.chrome_bottom);
    }
    text.draw(
        p,
        app.locale.tr("browse"),
        20.0 * v,
        title_h() + 34.0 * v,
        11.0,
        Color::WHITE.with_alpha(140),
    );
    let lib = &app.library;
    let nav: [(View, &str, usize); 9] = [
        (View::Library, View::Library.title_in(app.locale), lib.len()),
        (
            View::Songs,
            View::Songs.title_in(app.locale),
            lib.count_kind(MediaKind::Audio),
        ),
        (
            View::Videos,
            View::Videos.title_in(app.locale),
            lib.count_kind(MediaKind::Video),
        ),
        (
            View::Albums,
            View::Albums.title_in(app.locale),
            app.album_count,
        ),
        (
            View::Artists,
            View::Artists.title_in(app.locale),
            app.artist_count,
        ),
        (
            View::Playlists,
            View::Playlists.title_in(app.locale),
            app.playlists.len(),
        ),
        (
            View::Recent,
            View::Recent.title_in(app.locale),
            app.recent.ids().len(),
        ),
        (
            View::Smart,
            View::Smart.title_in(app.locale),
            app.smart.len(),
        ),
        (
            View::Settings,
            View::Settings.title_in(app.locale),
            app.settings_rows().len(),
        ),
    ];
    for (i, (view, label, count)) in nav.iter().enumerate() {
        let r = nav_rect_for(w, i);
        let active = app.view == *view;
        if active {
            p.rounded_rect(r, control_radius() + 2.0, mp.accent.with_alpha(235));
            p.rounded_rect(
                Rect::new(r.x() + 5.0 * v, r.center().y - 9.0 * v, 3.0 * v, 18.0 * v),
                1.5,
                mp.teal,
            );
        }
        let fg = if active {
            Color::WHITE
        } else {
            Color::WHITE.with_alpha(215)
        };
        let (cx, cy) = (r.x() + 20.0 * v, r.y() + r.height() / 2.0);
        match view {
            View::Library => icon_list(p, cx, cy, 11.0 * v, fg),
            View::Songs => icon_note(p, cx, cy, 11.0 * v, fg),
            View::Videos => icon_film(p, cx, cy, 11.0 * v, fg),
            View::Albums => icon_disc(p, cx, cy, 11.0 * v, fg),
            View::Artists => icon_person(p, cx, cy, 11.0 * v, fg),
            View::Playlists => icon_list(p, cx, cy, 11.0 * v, fg),
            View::Recent => icon_clock(p, cx, cy, 11.0 * v, fg),
            View::Smart => icon_shuffle(p, cx, cy, 11.0 * v, fg),
            View::Settings => icon_list(p, cx, cy, 11.0 * v, fg),
        }
        text.draw(
            p,
            label,
            r.x() + 42.0 * v,
            r.y() + r.height() / 2.0 + 5.0 * v,
            13.5,
            fg,
        );
        text.draw_right(
            p,
            &count.to_string(),
            r.right() - 12.0 * v,
            r.y() + r.height() / 2.0 + 5.0 * v,
            12.5,
            fg.with_alpha(180),
        );
    }

    // Honest stub card at the sidebar foot. Height tracks layout
    // scale; nav rows above are compressed enough at 150% that
    // the card no longer overlaps Smart playlists.
    let card_h = 100.0 * v;
    let card = Rect::new(
        12.0 * v,
        h - now_h() - 12.0 * v - card_h,
        side_w_for(w) - 24.0 * v,
        card_h,
    );
    p.rounded_rect(card, card_radius(), Color::WHITE.with_alpha(18));
    p.border(card, card_radius(), 1.0, mp.teal.with_alpha(90));
    pill(
        p,
        text,
        "PURE RUST",
        card.x() + 12.0 * v,
        card.y() + 10.0 * v,
        CRAB,
        Color::WHITE,
    );
    // Re-wrapped at scale so no line truncates in the card.
    let (line1, line2, line3) = if app.demo && v > 1.05 {
        (
            "Demo catalog: stub",
            "output. Open a folder",
            "to play real audio.",
        )
    } else if app.demo {
        (
            "Demo catalog: stub output.",
            "Open a folder to play",
            "real audio and video.",
        )
    } else if v > 1.05 {
        (
            "Audio + MJPEG/raw",
            "video in pure Rust.",
            "Label shows output.",
        )
    } else {
        (
            "Audio + MJPEG/raw video",
            "decode in pure Rust.",
            "Label shows output path.",
        )
    };
    for (i, line) in [line1, line2, line3].iter().enumerate() {
        text.draw_fit(
            p,
            line,
            card.x() + 12.0 * v,
            card.y() + (48.0 + i as f32 * 18.0) * v,
            12.5,
            card.width() - 24.0 * v,
            if i == 0 {
                Color::WHITE
            } else {
                Color::WHITE.with_alpha(190)
            },
        );
    }
}

/// Draw one album/artist card (grid or compact hero form).
#[allow(clippy::too_many_arguments)]
fn draw_media_card(
    p: &mut Painter,
    text: &Text,
    rect: Rect,
    group: &MediaCardGroup,
    mp: &MediaPalette,
    ink: Color,
    muted: Color,
    selected: bool,
    playing: bool,
    compact: bool,
) {
    let v = layout_s();
    let rad = card_radius();
    p.rounded_rect(
        Rect::new(rect.x(), rect.y() + 3.0, rect.width(), rect.height()),
        rad,
        mp.shadow,
    );
    p.rounded_rect(rect, rad, mp.card);
    if selected || playing {
        p.border(rect, rad, 2.0, if playing { mp.teal } else { mp.accent });
    } else {
        p.border(rect, rad, 1.0, mp.line);
    }
    let (top_c, bottom_c) = cover_gradient(&group.title);
    let meta = format!(
        "{} track{} - {}{}",
        group.ids.len(),
        if group.ids.len() == 1 { "" } else { "s" },
        format_duration(Some(group.secs)),
        if group.unknown > 0 { "+" } else { "" }
    );
    if compact {
        let cover = Rect::new(
            rect.x() + 10.0 * v,
            rect.y() + 10.0 * v,
            rect.height() - 20.0 * v,
            rect.height() - 20.0 * v,
        );
        p.rounded_rect_gradient(cover, rad - 2.0, top_c, bottom_c);
        icon_disc(
            p,
            cover.center().x,
            cover.center().y,
            13.0 * v,
            Color::WHITE,
        );
        let tx = cover.right() + 12.0 * v;
        let tw = (rect.right() - tx - 10.0 * v).max(30.0);
        text.draw_fit(p, &group.title, tx, rect.y() + 28.0 * v, 13.5, tw, ink);
        text.draw_fit(p, &group.subtitle, tx, rect.y() + 47.0 * v, 12.0, tw, muted);
        text.draw_fit(p, &meta, tx, rect.y() + 65.0 * v, 11.5, tw, mp.teal);
        return;
    }
    let pad = 12.0 * v;
    let cover = Rect::new(
        rect.x() + pad,
        rect.y() + pad,
        rect.width() - pad * 2.0,
        (rect.height() - 68.0 * v - pad).max(40.0),
    );
    p.rounded_rect_gradient(cover, rad - 2.0, top_c, bottom_c);
    // Disc rings + note glyph + initial: generated art, never
    // presented as a real cover.
    let cc = cover.center();
    let ring = (cover.width().min(cover.height()) * 0.34).max(16.0);
    p.circle_border(cc, ring, 2.0, Color::WHITE.with_alpha(150));
    p.circle_border(cc, ring * 0.62, 1.5, Color::WHITE.with_alpha(90));
    p.circle(cc, ring * 0.16, Color::WHITE.with_alpha(220));
    icon_note(
        p,
        cover.x() + 20.0 * v,
        cover.bottom() - 18.0 * v,
        11.0 * v,
        Color::WHITE.with_alpha(230),
    );
    if let Some(initial) = group.title.chars().next() {
        let label = initial.to_uppercase().to_string();
        text.draw_right(
            p,
            &label,
            cover.right() - 12.0 * v,
            cover.y() + 30.0 * v,
            24.0,
            Color::WHITE.with_alpha(235),
        );
    }
    if playing {
        pill(
            p,
            text,
            "Playing",
            cover.x() + 8.0 * v,
            cover.y() + 8.0 * v,
            mp.accent,
            mp.on_accent,
        );
    }
    let tx = rect.x() + pad;
    let tw = rect.width() - pad * 2.0;
    text.draw_fit(
        p,
        &group.title,
        tx,
        cover.bottom() + 22.0 * v,
        14.0,
        tw,
        ink,
    );
    text.draw_fit(
        p,
        &group.subtitle,
        tx,
        cover.bottom() + 40.0 * v,
        12.5,
        tw,
        muted,
    );
    text.draw_fit(p, &meta, tx, cover.bottom() + 57.0 * v, 11.5, tw, mp.teal);
}

/// Centered empty-state card (no matches / empty views).
fn draw_empty_state(
    p: &mut Painter,
    text: &Text,
    main: Rect,
    top: f32,
    title: &str,
    hint: &str,
    mp: &MediaPalette,
    ink: Color,
    muted: Color,
) {
    let v = layout_s();
    let card_w = (main.width() - 96.0 * v).clamp(260.0, 520.0);
    let card = Rect::new(
        main.center().x - card_w / 2.0,
        top + 28.0 * v,
        card_w,
        132.0 * v,
    );
    let rad = card_radius();
    p.rounded_rect(card, rad, mp.card);
    p.border(card, rad, 1.0, mp.line);
    p.circle(
        Point::new(card.center().x, card.y() + 38.0 * v),
        20.0 * v,
        mp.teal_soft,
    );
    icon_note(p, card.center().x, card.y() + 38.0 * v, 12.0 * v, mp.teal);
    let tw = text.width(title, 15.0);
    text.draw(
        p,
        title,
        card.center().x - tw / 2.0,
        card.y() + 82.0 * v,
        15.0,
        ink,
    );
    let hw = text.width(hint, 12.5).min(card.width() - 32.0 * v);
    text.draw_fit(
        p,
        hint,
        card.center().x - hw / 2.0,
        card.y() + 106.0 * v,
        12.5,
        card.width() - 32.0 * v,
        muted,
    );
}

fn draw_main(
    app: &App,
    text: &Text,
    p: &mut Painter,
    main: Rect,
    ink: Color,
    muted: Color,
    line_c: Color,
    dark: bool,
) {
    let v = layout_s();
    let x = main.x() + 24.0 * v;
    text.draw(
        p,
        app.view.title_in(app.locale),
        x,
        main.y() + 42.0 * v,
        26.0,
        ink,
    );
    if app.view == View::Smart {
        draw_smart(app, text, p, main, ink, muted, line_c, dark);
        return;
    }
    if app.view == View::Settings {
        draw_settings(app, text, p, main, ink, muted, line_c, dark);
        return;
    }
    let visible = app.visible();
    let subtitle = if app.view == View::Playlists {
        match app.playlists.get(
            app.playlist_selected
                .min(app.playlists.len().saturating_sub(1)),
        ) {
            Some(pl) => {
                let (secs, unknown) = pl.total_duration(&app.library);
                format!(
                    "{} - {} tracks, {}{}",
                    pl.name,
                    pl.track_ids.len(),
                    format_duration(Some(secs)),
                    if unknown > 0 {
                        format!(" (+{unknown} unknown)")
                    } else {
                        String::new()
                    }
                )
            }
            None => "No playlists yet".to_string(),
        }
    } else {
        format!(
            "{} items - {} songs, {} videos{}",
            visible.len(),
            app.library.count_kind(MediaKind::Audio),
            app.library.count_kind(MediaKind::Video),
            if app.demo { " - demo catalog" } else { "" }
        )
    };
    text.draw_fit(
        p,
        &subtitle,
        x,
        main.y() + 66.0 * v,
        13.0,
        // Reserve room for the right-aligned position label.
        main.width() - 48.0 * v - 110.0 * v,
        muted,
    );

    let mp = media_palette(app.theme.kind);
    // Command toolbar: one pill group enclosing the chips.
    let labels = action_labels(app.locale, app.view);
    let shown = labels
        .iter()
        .take_while(|_| true)
        .enumerate()
        .filter(|(i, _)| action_chip_rect(main, *i).right() <= main.right() - 16.0)
        .count();
    let toolbar = command_toolbar_rect(main, shown.max(1));
    p.rounded_rect(toolbar, toolbar.height() / 2.0, mp.teal_soft);
    p.border(toolbar, toolbar.height() / 2.0, 1.0, line_c);
    for (i, label) in labels.iter().enumerate() {
        let r = action_chip_rect(main, i);
        if r.right() > main.right() - 16.0 {
            break;
        }
        let primary = i == 0;
        p.rounded_rect(
            r,
            r.height() / 2.0,
            if primary { mp.accent } else { mp.card },
        );
        if !primary {
            p.border(r, r.height() / 2.0, 1.0, line_c);
        }
        let tw = text.width(label, 12.5);
        text.draw(
            p,
            label,
            r.center().x - tw / 2.0,
            r.center().y + 4.5 * v,
            12.5,
            if primary { mp.on_accent } else { ink },
        );
    }

    // Library featured-albums hero strip.
    let hero = hero_h(app.view, app.query.is_empty(), main);
    if hero > 0.0 {
        let groups = group_media_cards(View::Albums, &visible);
        let count = groups.len().min(4);
        if count > 0 {
            let hr = hero_rect(main);
            text.draw(
                p,
                "FEATURED ALBUMS",
                hr.x(),
                hr.y() + 13.0 * v,
                11.0,
                mp.teal,
            );
            let current_id = app.player.current_id();
            for (i, group) in groups.iter().take(count).enumerate() {
                let selected = app
                    .selected
                    .map(|id| group.ids.contains(&id))
                    .unwrap_or(false);
                let playing = current_id
                    .map(|id| group.ids.contains(&id))
                    .unwrap_or(false);
                draw_media_card(
                    p,
                    text,
                    hero_card_rect(main, i, count),
                    group,
                    &mp,
                    ink,
                    muted,
                    selected,
                    playing,
                    true,
                );
            }
        }
    }
    // Albums / Artists: responsive card grid instead of rows.
    if matches!(app.view, View::Albums | View::Artists) {
        let video = app.current_video_frame();
        let video_gap = if video.is_none() {
            app.current_video_gap()
        } else {
            None
        };
        let panel_h = if video.is_some() || video_gap.is_some() {
            (main.height() * 0.58).min(400.0)
        } else {
            0.0
        };
        let groups = group_media_cards(app.view, &visible);
        let (top, cols, cw, ch, gap, max_visible) = card_grid_layout(main, panel_h, groups.len());
        if groups.is_empty() {
            draw_empty_state(
                p,
                text,
                main,
                top,
                app.locale.tr("nothing_here"),
                if app.query.is_empty() {
                    app.locale.tr("empty_add_folder")
                } else {
                    app.locale.tr("empty_no_matches")
                },
                &mp,
                ink,
                muted,
            );
        } else {
            let start = app.scroll.min(groups.len().saturating_sub(1));
            let current_id = app.player.current_id();
            for (i, group) in groups.iter().skip(start).take(max_visible).enumerate() {
                let selected = app
                    .selected
                    .map(|id| group.ids.contains(&id))
                    .unwrap_or(false);
                let playing = current_id
                    .map(|id| group.ids.contains(&id))
                    .unwrap_or(false);
                draw_media_card(
                    p,
                    text,
                    card_rect(main, top, i, cols, cw, ch, gap),
                    group,
                    &mp,
                    ink,
                    muted,
                    selected,
                    playing,
                    false,
                );
            }
            if groups.len() > max_visible {
                let label = format!(
                    "{}-{} of {}",
                    start + 1,
                    (start + max_visible).min(groups.len()),
                    groups.len()
                );
                text.draw_right(
                    p,
                    &label,
                    main.right() - 24.0 * v,
                    main.y() + 66.0 * v,
                    12.0,
                    muted,
                );
            }
        }
        if panel_h > 0.0 {
            draw_video_panel(app, text, p, main, panel_h, video, video_gap);
        }
        return;
    }

    // Column header (below the chips at any scale)
    let head_y = head_y_for(main, hero);
    let col_title = x + 34.0 * v;
    let col_artist = main.x() + main.width() * 0.46;
    let col_album = main.x() + main.width() * 0.68;
    let col_time = main.right() - 24.0 * v;
    for (label, cx) in [
        (app.locale.tr("title"), col_title),
        (app.locale.tr("artist"), col_artist),
        (app.locale.tr("album"), col_album),
    ] {
        text.draw(p, label, cx, head_y, 11.5, muted);
    }
    text.draw_right(p, app.locale.tr("time"), col_time, head_y, 11.5, muted);
    p.line(
        Point::new(x, head_y + 10.0 * v),
        Point::new(main.right() - 24.0 * v, head_y + 10.0 * v),
        1.0,
        line_c,
    );

    // Video panel: when the current track is a real video file,
    // the bottom of the main area shows the decoded frame at
    // the transport position (or the honest indexed-only gap).
    let video = app.current_video_frame();
    let video_gap = if video.is_none() {
        app.current_video_gap()
    } else {
        None
    };
    let panel_h = if video.is_some() || video_gap.is_some() {
        (main.height() * 0.58).min(400.0)
    } else {
        0.0
    };
    let current = app.player.current_id();
    let top = rows_top_for(main, hero);
    let max_rows = (((main.bottom() - panel_h - top) / row_h()).floor() as usize).max(1);
    let scroll = app.scroll.min(visible.len().saturating_sub(1));
    for (i, track) in visible.iter().skip(scroll).take(max_rows).enumerate() {
        let ry = top + i as f32 * row_h();
        let row = Rect::new(
            main.x() + 12.0 * v,
            ry,
            main.width() - 24.0 * v,
            row_h() - 4.0,
        );
        let is_current = current == Some(track.id);
        let is_selected = app.selected == Some(track.id);
        suite::list_row(
            p,
            row,
            &suite::palette(app.theme.kind),
            is_selected,
            is_current,
        );
        if !is_current && !is_selected && i % 2 == 1 {
            p.rounded_rect(
                row,
                8.0,
                if dark {
                    Color::WHITE.with_alpha(10)
                } else {
                    NAVY.with_alpha(10)
                },
            );
        }
        let base = ry + (row_h() - 4.0) / 2.0 + 6.0 * v;
        // Kind / playing glyph
        let (gx, gy) = (x + 10.0 * v, ry + row_h() / 2.0 - 2.0);
        if is_current && app.player.state == PlaybackState::Playing {
            // Equalizer bars
            for (j, bh) in [8.0, 14.0, 10.0].iter().enumerate() {
                p.rounded_rect(
                    Rect::new(
                        gx - 8.0 * v + j as f32 * 6.0 * v,
                        gy + 7.0 * v - bh * v,
                        3.5 * v,
                        bh * v,
                    ),
                    1.5,
                    CRAB,
                );
            }
        } else if track.kind == MediaKind::Video {
            icon_film(p, gx, gy, 10.0 * v, muted);
        } else {
            icon_note(p, gx, gy, 10.0 * v, muted);
        }
        let title_color = if is_current { mp.accent_ink } else { ink };
        // Badge block is right-aligned to the Artist column with
        // measured pill widths, so VIDEO/CC never run under the
        // artist text at 150% (fixed offsets did).
        let mut badges: Vec<(&str, Color)> = Vec::new();
        if !track.subtitles.is_empty() {
            badges.push(("CC", CRAB));
        }
        if track.kind == MediaKind::Video {
            badges.push(("VIDEO", NAVY));
        }
        let badge_block: f32 = badges
            .iter()
            .map(|(label, _)| pill_w(text, label) + 6.0 * v)
            .sum();
        let badge_reserve = if badges.is_empty() {
            14.0 * v
        } else {
            // Extra gap so a truncated title never touches a badge.
            badge_block + 18.0 * v
        };
        text.draw_fit(
            p,
            &track.title,
            col_title,
            base,
            14.0,
            col_artist - col_title - badge_reserve,
            title_color,
        );
        let mut badge_x = col_artist - 10.0 * v - badge_block;
        for (label, fill) in &badges {
            let w = pill(
                p,
                text,
                label,
                badge_x,
                ry + (row_h() - 4.0 - pill_h()) / 2.0,
                *fill,
                Color::WHITE,
            );
            badge_x += w + 6.0 * v;
        }
        text.draw_fit(
            p,
            track.display_artist(),
            col_artist,
            base,
            13.5,
            col_album - col_artist - 14.0 * v,
            muted,
        );
        text.draw_fit(
            p,
            track.display_album(),
            col_album,
            base,
            13.5,
            col_time - col_album - text.width(&track.duration_label(), 13.5) - 16.0 * v,
            muted,
        );
        text.draw_right(p, &track.duration_label(), col_time, base, 13.5, muted);
    }
    if visible.is_empty() {
        draw_empty_state(
            p,
            text,
            main,
            top,
            app.locale.tr("nothing_here"),
            if app.view == View::Playlists {
                app.locale.tr("empty_playlists_hint")
            } else if app.query.is_empty() {
                app.locale.tr("empty_add_folder")
            } else {
                app.locale.tr("empty_no_matches")
            },
            &mp,
            ink,
            muted,
        );
    }
    // Scrollbar + position label when the list overflows.
    if visible.len() > max_rows {
        let track_rect = Rect::new(
            main.right() - 10.0,
            top,
            4.0,
            (main.bottom() - panel_h - top).max(20.0),
        );
        p.rounded_rect(track_rect, 2.0, line_c);
        let thumb_h = (track_rect.height() * max_rows as f32 / visible.len() as f32).max(24.0);
        let thumb_y = track_rect.y()
            + (track_rect.height() - thumb_h) * scroll as f32
                / (visible.len() - max_rows).max(1) as f32;
        p.rounded_rect(Rect::new(track_rect.x(), thumb_y, 4.0, thumb_h), 2.0, CRAB);
        let label = format!(
            "{}-{} of {}",
            scroll + 1,
            (scroll + max_rows).min(visible.len()),
            visible.len()
        );
        text.draw_right(
            p,
            &label,
            main.right() - 24.0 * v,
            main.y() + 66.0 * v,
            12.0,
            muted,
        );
    }
    if panel_h > 0.0 {
        draw_video_panel(app, text, p, main, panel_h, video, video_gap);
    }
}

/// Letterboxed decoded frame + codec label + subtitle cue, or
/// the indexed-only explanation for inter-frame codecs.
fn draw_video_panel(
    app: &App,
    text: &Text,
    p: &mut Painter,
    main: Rect,
    panel_h: f32,
    video: Option<(render::image::Image, String)>,
    gap: Option<String>,
) {
    let v = layout_s();
    let panel = Rect::new(
        main.x() + 24.0 * v,
        main.bottom() - panel_h - 12.0 * v,
        main.width() - 48.0 * v,
        panel_h,
    );
    p.rounded_rect(panel, card_radius(), Color::rgb(0x05, 0x0d, 0x12));
    p.border(
        panel,
        card_radius(),
        1.0,
        media_palette(app.theme.kind).teal.with_alpha(90),
    );
    match video {
        Some((img, label)) => {
            // Letterbox: fit inside the panel, keep aspect.
            let avail = Rect::new(
                panel.x() + 10.0 * v,
                panel.y() + 34.0 * v,
                panel.width() - 20.0 * v,
                panel.height() - 46.0 * v,
            );
            let scale = (avail.width() / img.width as f32).min(avail.height() / img.height as f32);
            let dw = img.width as f32 * scale;
            let dh = img.height as f32 * scale;
            let dest = Rect::new(
                avail.x() + (avail.width() - dw) / 2.0,
                avail.y() + (avail.height() - dh) / 2.0,
                dw,
                dh,
            );
            p.image_rect(&img, dest);
            pill(
                p,
                text,
                "VIDEO",
                panel.x() + 12.0 * v,
                panel.y() + 8.0 * v,
                CRAB,
                Color::WHITE,
            );
            text.draw_fit(
                p,
                &label,
                panel.x() + 12.0 * v + pill_w(text, "VIDEO") + 10.0 * v,
                panel.y() + 22.0 * v,
                12.5,
                panel.width() - pill_w(text, "VIDEO") - 34.0 * v,
                Color::WHITE.with_alpha(220),
            );
            if let Some(cue) = app.current_cue() {
                draw_cue_strip(p, text, &dest, &cue);
            }
        }
        None => {
            icon_film(
                p,
                panel.x() + 34.0 * v,
                panel.y() + 34.0 * v,
                16.0 * v,
                Color::WHITE.with_alpha(200),
            );
            text.draw(
                p,
                "Video indexed only",
                panel.x() + 62.0 * v,
                panel.y() + 40.0 * v,
                16.0,
                Color::WHITE,
            );
            if let Some(gap) = gap {
                // One line for indexed-only codecs; Matroska/
                // WebM passes a multi-line demux summary. Long
                // lines wrap instead of truncating mid-word.
                let max_w = panel.width() - 48.0 * v;
                let mut line_y = panel.y() + 72.0 * v;
                'lines: for line in gap.lines() {
                    let mut rest = line;
                    loop {
                        if line_y > panel.bottom() - 52.0 * v {
                            // reserve cue strip
                            break 'lines;
                        }
                        if text.width(rest, 13.0) <= max_w {
                            text.draw(
                                p,
                                rest,
                                panel.x() + 24.0 * v,
                                line_y,
                                13.0,
                                Color::WHITE.with_alpha(205),
                            );
                            line_y += 21.0 * v;
                            break;
                        }
                        // Wrap at the last space that fits.
                        let mut cut = None;
                        for (i, ch) in rest.char_indices() {
                            if ch == ' ' && text.width(&rest[..i], 13.0) <= max_w {
                                cut = Some(i);
                            }
                        }
                        match cut {
                            Some(i) if i > 0 => {
                                text.draw(
                                    p,
                                    &rest[..i],
                                    panel.x() + 24.0,
                                    line_y,
                                    13.0,
                                    Color::WHITE.with_alpha(205),
                                );
                                line_y += 21.0 * v;
                                rest = rest[i + 1..].trim_start();
                            }
                            _ => {
                                text.draw_fit(
                                    p,
                                    rest,
                                    panel.x() + 24.0,
                                    line_y,
                                    13.0,
                                    max_w,
                                    Color::WHITE.with_alpha(205),
                                );
                                line_y += 21.0 * v;
                                break;
                            }
                        }
                    }
                }
            }
            // Embedded/sidecar cue at the transport position,
            // even though no video frame decodes yet.
            if let Some(cue) = app.current_cue() {
                draw_cue_strip(p, text, &panel, &cue);
            }
        }
    }
}

/// Subtitle overlay: dark strip + centered text along the
/// bottom of `area`. Multi-line cues show their first line
/// (the strip is one line tall).
fn draw_cue_strip(p: &mut Painter, text: &Text, area: &Rect, cue: &str) {
    let v = layout_s();
    let cue = cue.lines().next().unwrap_or(cue);
    let cue_w = (text.width(cue, 15.0) + 28.0 * v).min(area.width() - 16.0 * v);
    let strip = Rect::new(
        area.x() + (area.width() - cue_w) / 2.0,
        area.bottom() - 40.0 * v,
        cue_w,
        30.0 * v,
    );
    p.rounded_rect(strip, 6.0, Color::BLACK.with_alpha(185));
    let tw = text.width(cue, 15.0).min(cue_w - 20.0 * v);
    text.draw_fit(
        p,
        cue,
        strip.x() + (cue_w - tw) / 2.0,
        strip.y() + 21.0 * v,
        15.0,
        cue_w - 20.0 * v,
        Color::WHITE,
    );
}

fn smart_card_rect(main: Rect, i: usize) -> Rect {
    let v = layout_s();
    let cols = 3usize;
    let gap = 12.0 * v;
    let cw = (main.width() - 48.0 * v - gap * (cols as f32 - 1.0)) / cols as f32;
    Rect::new(
        main.x() + 24.0 * v + (i % cols) as f32 * (cw + gap),
        main.y() + 78.0 * v + (i / cols) as f32 * 86.0 * v,
        cw,
        76.0 * v,
    )
}
fn smart_list_top(main: Rect) -> f32 {
    main.y() + (78.0 + 2.0 * 86.0 + 14.0) * layout_s()
}

fn spec_color(intensity: f32) -> Color {
    // Navy -> teal -> crab orange -> pale yellow heat ramp.
    let stops = [
        (0.0f32, (0x0d, 0x1f, 0x36)),
        (0.35, (0x0f, 0x6e, 0x8c)),
        (0.65, (0xf0, 0x64, 0x23)),
        (1.0, (0xff, 0xe8, 0xa3)),
    ];
    let t = intensity.clamp(0.0, 1.0);
    for pair in stops.windows(2) {
        let (t0, c0) = pair[0];
        let (t1, c1) = pair[1];
        if t <= t1 {
            let f = if t1 > t0 { (t - t0) / (t1 - t0) } else { 0.0 };
            let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * f).round() as u8;
            return Color::rgb(mix(c0.0, c1.0), mix(c0.1, c1.1), mix(c0.2, c1.2));
        }
    }
    Color::rgb(0xff, 0xe8, 0xa3)
}

fn draw_settings(
    app: &App,
    text: &Text,
    p: &mut Painter,
    main: Rect,
    ink: Color,
    muted: Color,
    line_c: Color,
    dark: bool,
) {
    let v = layout_s();
    let x = main.x() + 24.0 * v;
    text.draw_fit(
        p,
        app.locale.tr("settings_hint"),
        x,
        main.y() + 66.0 * v,
        13.0,
        main.width() - 48.0 * v,
        muted,
    );
    let rows = app.settings_rows();
    let top = main.y() + 92.0 * v;
    let rh = ((main.bottom() - top - 12.0 * v) / rows.len() as f32).min(row_h());
    for (i, (key, value)) in rows.iter().enumerate() {
        let r = Rect::new(
            main.x() + 12.0 * v,
            top + i as f32 * rh,
            main.width() - 24.0 * v,
            rh - 4.0,
        );
        let selected = i == app.settings_selected;
        suite::list_row(p, r, &suite::palette(app.theme.kind), selected, false);
        if selected {
            p.border(
                r,
                control_radius(),
                2.0,
                media_palette(app.theme.kind).accent,
            );
        }
        text.draw_fit(
            p,
            app.locale.tr(key),
            x,
            r.center().y + 5.0 * v,
            13.5,
            main.width() * 0.42,
            ink,
        );
        let fitted = text.fit(value, 13.5, main.width() * 0.52);
        text.draw_right(
            p,
            &fitted,
            r.right() - 16.0 * v,
            r.center().y + 5.0 * v,
            13.5,
            if dark {
                Color::WHITE
            } else {
                media_palette(app.theme.kind).teal
            },
        );
        p.line(
            Point::new(x, r.bottom()),
            Point::new(r.right() - 12.0 * v, r.bottom()),
            1.0,
            line_c,
        );
    }
}

fn draw_smart(
    app: &App,
    text: &Text,
    p: &mut Painter,
    main: Rect,
    ink: Color,
    muted: Color,
    line_c: Color,
    dark: bool,
) {
    let v = layout_s();
    let x = main.x() + 24.0 * v;
    let stats = app.stats();
    let now = now_secs();
    text.draw_fit(
        p,
        "Rule-based playlists that update themselves as your library and listening change.",
        x,
        main.y() + 66.0 * v,
        13.0,
        main.width() - 48.0 * v,
        muted,
    );
    // Preset cards with live match counts and rule summaries.
    for (i, playlist) in app.smart.iter().enumerate() {
        let r = smart_card_rect(main, i);
        let selected = i == app.smart_selected;
        p.rounded_rect(
            r,
            card_radius(),
            if selected {
                CRAB.with_alpha(if dark { 46 } else { 30 })
            } else if dark {
                Color::WHITE.with_alpha(14)
            } else {
                NAVY.with_alpha(10)
            },
        );
        p.border(
            r,
            card_radius(),
            if selected { 2.0 } else { 1.0 },
            if selected { CRAB } else { line_c },
        );
        let count = playlist.evaluate(&app.library, &stats, now).len();
        text.draw_fit(
            p,
            &playlist.name,
            r.x() + 14.0 * v,
            r.y() + 26.0 * v,
            15.0,
            r.width() - 70.0 * v,
            ink,
        );
        text.draw_right(
            p,
            &count.to_string(),
            r.right() - 14.0 * v,
            r.y() + 26.0 * v,
            16.0,
            CRAB,
        );
        // Rule summary, wrapped by hand into two fitted lines.
        let desc = playlist.describe();
        let (line1, line2) = match desc.char_indices().nth(36) {
            Some((idx, _)) if desc.len() > 40 => {
                let split = desc[..idx].rfind(' ').unwrap_or(idx);
                (desc[..split].to_string(), desc[split + 1..].to_string())
            }
            _ => (desc, String::new()),
        };
        text.draw_fit(
            p,
            &line1,
            r.x() + 14.0 * v,
            r.y() + 48.0 * v,
            11.5,
            r.width() - 28.0 * v,
            muted,
        );
        if !line2.is_empty() {
            text.draw_fit(
                p,
                &line2,
                r.x() + 14.0 * v,
                r.y() + 64.0 * v,
                11.5,
                r.width() - 28.0 * v,
                muted,
            );
        }
    }

    // Selected playlist tracks (compact rows).
    let list_top = smart_list_top(main);
    let selected_name = app
        .smart
        .get(app.smart_selected)
        .map(|pl| pl.name.clone())
        .unwrap_or_default();
    text.draw(p, &selected_name, x, list_top, 16.0, ink);
    let visible = app.visible();
    text.draw_right(
        p,
        &format!("{} tracks", visible.len()),
        main.right() - 24.0 * v,
        list_top,
        12.5,
        muted,
    );
    let spec_h = 118.0 * v;
    let rows_area_bottom = main.bottom() - spec_h - 16.0 * v;
    let max_rows =
        (((rows_area_bottom - (list_top + 12.0 * v)) / (34.0 * v)).floor() as usize).max(1);
    let current = app.player.current_id();
    for (i, track) in visible.iter().skip(app.scroll).take(max_rows).enumerate() {
        let ry = list_top + 12.0 * v + i as f32 * 34.0 * v;
        let row = Rect::new(main.x() + 12.0 * v, ry, main.width() - 24.0 * v, 30.0 * v);
        suite::list_row(
            p,
            row,
            &suite::palette(app.theme.kind),
            app.selected == Some(track.id),
            current == Some(track.id),
        );
        icon_note(p, x + 10.0 * v, ry + 15.0 * v, 9.0 * v, muted);
        text.draw_fit(
            p,
            &track.title,
            x + 30.0 * v,
            ry + 20.0 * v,
            13.5,
            main.width() * 0.36,
            ink,
        );
        text.draw_fit(
            p,
            track.display_artist(),
            main.x() + main.width() * 0.46,
            ry + 20.0 * v,
            12.5,
            main.width() * 0.24,
            muted,
        );
        let st = stats.get(&track.id).copied().unwrap_or_default();
        let meta = if st.play_count > 0 {
            format!("{} plays", st.play_count)
        } else {
            "never played".to_string()
        };
        text.draw_right(
            p,
            &meta,
            main.right() - 92.0 * v,
            ry + 20.0 * v,
            12.0,
            muted,
        );
        text.draw_right(
            p,
            &track.duration_label(),
            main.right() - 24.0 * v,
            ry + 20.0 * v,
            12.5,
            muted,
        );
    }
    if visible.is_empty() {
        text.draw(
            p,
            "No tracks match these rules yet.",
            x,
            list_top + 36.0 * v,
            13.0,
            muted,
        );
    }

    // Analysis strip: spectrogram + waveform + loudness.
    let strip = Rect::new(
        x,
        main.bottom() - spec_h,
        main.width() - 48.0 * v,
        spec_h - 12.0 * v,
    );
    p.rounded_rect(strip, card_radius(), Color::rgb(0x0a, 0x24, 0x31));
    let title = format!("Spectrogram · {}", app.spec_label);
    let info = app.spec_loud.as_ref().map(|loud| {
        format!(
            "peak {:.1} dBFS · RMS {:.1} dBFS · crest {:.1} dB",
            loud.peak_db, loud.rms_db, loud.crest_db
        )
    });
    // Measured reserve so the title never runs under the
    // loudness readout at scale.
    let info_w = info
        .as_ref()
        .map(|info| text.width(info, 11.5) + 20.0 * v)
        .unwrap_or(0.0);
    text.draw_fit(
        p,
        &title,
        strip.x() + 14.0 * v,
        strip.y() + 22.0 * v,
        12.5,
        strip.width() - 28.0 * v - info_w,
        Color::WHITE,
    );
    if let Some(info) = &info {
        text.draw_right(
            p,
            info,
            strip.right() - 14.0 * v,
            strip.y() + 22.0 * v,
            11.5,
            Color::WHITE.with_alpha(200),
        );
    }
    let plot = Rect::new(
        strip.x() + 14.0 * v,
        strip.y() + 32.0 * v,
        strip.width() - 28.0 * v,
        strip.height() - 46.0 * v,
    );
    if let Some(spec) = &app.spec {
        if !spec.frames.is_empty() {
            let cell_w = plot.width() / spec.frames.len() as f32;
            let cell_h = plot.height() / spec.bands as f32;
            for (fi, frame) in spec.frames.iter().enumerate() {
                for band in 0..spec.bands {
                    let intensity = spec.intensity(fi, band).powf(0.55);
                    if intensity < 0.04 {
                        continue;
                    }
                    let _ = frame;
                    let cx = plot.x() + fi as f32 * cell_w;
                    // Low frequencies at the bottom.
                    let cy = plot.bottom() - (band as f32 + 1.0) * cell_h;
                    p.fill_rect(
                        Rect::new(cx, cy, cell_w.max(1.0), cell_h.max(1.0)),
                        spec_color(intensity),
                    );
                }
            }
        }
        // Waveform overlay (white min/max columns).
        if !app.spec_wave.is_empty() {
            let mid = plot.center().y;
            let bw = plot.width() / app.spec_wave.len() as f32;
            for (i, bucket) in app.spec_wave.iter().enumerate() {
                let top = mid - bucket.max.clamp(0.0, 1.0) * plot.height() * 0.42;
                let bottom = mid - bucket.min.clamp(-1.0, 0.0) * plot.height() * 0.42;
                p.fill_rect(
                    Rect::new(
                        plot.x() + i as f32 * bw,
                        top,
                        (bw * 0.7).max(1.0),
                        (bottom - top).max(1.0),
                    ),
                    Color::WHITE.with_alpha(95),
                );
            }
        }
        text.draw(
            p,
            "30 Hz",
            plot.x(),
            plot.bottom() + 12.0 * v,
            10.0,
            Color::WHITE.with_alpha(160),
        );
        text.draw_right(
            p,
            &format!("{:.0} kHz", spec.max_hz / 1000.0),
            plot.right(),
            plot.bottom() + 12.0 * v,
            10.0,
            Color::WHITE.with_alpha(160),
        );
    } else {
        text.draw(
            p,
            "Play a decodable track (WAV/FLAC/Vorbis/MP3) to analyze its PCM.",
            plot.x(),
            plot.center().y,
            12.5,
            Color::WHITE.with_alpha(190),
        );
    }
}

fn draw_right(
    app: &App,
    text: &Text,
    p: &mut Painter,
    right: Rect,
    ink: Color,
    muted: Color,
    line_c: Color,
    _dark: bool,
) {
    let v = layout_s();
    let x = right.x() + 20.0 * v;
    let inner_w = right.width() - 40.0 * v;
    let mut y = right.y() + 36.0 * v;
    text.draw(p, app.locale.tr("up_next"), x, y, 16.0, ink);
    if app.player.shuffle {
        pill(
            p,
            text,
            app.locale.tr("shuffle"),
            right.right() - 20.0 * v - pill_w(text, app.locale.tr("shuffle")),
            y - pill_h() + 4.0 * v,
            CRAB,
            Color::WHITE,
        );
    }
    y += 16.0 * v;
    // Entries pitch with layout scale; show fewer Up-next rows
    // at 125%/150% so Playlists/Subtitles still fit the panel
    // instead of running under the now bar. 5 at 100%, 4 at
    // 125%, 3 at 150% for the 1280x800 logical window.
    let pitch = 44.0 * v;
    let reserve = 332.0 * v;
    let max_up = (((right.height() - reserve) / pitch).floor() as i32).clamp(1, 5) as usize;
    let up_next = app.player.up_next(max_up);
    if up_next.is_empty() {
        text.draw(
            p,
            app.locale.tr("queue_empty"),
            x,
            y + 18.0 * v,
            13.0,
            muted,
        );
        y += 34.0 * v;
    }
    for id in &up_next {
        if let Some(track) = app.library.get(*id) {
            let dur = track.duration_label();
            // Measured reserve: titles never collide with the
            // duration at scale (fixed 76px reserve did).
            let fit_w = inner_w - 26.0 * v - text.width(&dur, 12.5) - 12.0 * v;
            icon_note(p, x + 8.0 * v, y + 16.0 * v, 9.0 * v, muted);
            text.draw_fit(
                p,
                &track.title,
                x + 26.0 * v,
                y + 15.0 * v,
                13.5,
                fit_w,
                ink,
            );
            text.draw_fit(
                p,
                track.display_artist(),
                x + 26.0 * v,
                y + 33.0 * v,
                12.0,
                fit_w,
                muted,
            );
            text.draw_right(p, &dur, right.right() - 20.0 * v, y + 15.0 * v, 12.5, muted);
        }
        y += pitch;
    }

    y += 10.0 * v;
    p.line(
        Point::new(x, y),
        Point::new(right.right() - 20.0 * v, y),
        1.0,
        line_c,
    );
    y += 32.0 * v;
    text.draw(p, app.locale.tr("playlists"), x, y, 16.0, ink);
    y += 14.0 * v;
    for pl in &app.playlists {
        let (secs, _) = pl.total_duration(&app.library);
        let dur = format_duration(Some(secs));
        let fit_w = inner_w - 26.0 * v - text.width(&dur, 12.5) - 12.0 * v;
        icon_list(p, x + 8.0 * v, y + 16.0 * v, 9.0 * v, muted);
        text.draw_fit(p, &pl.name, x + 26.0 * v, y + 15.0 * v, 13.5, fit_w, ink);
        text.draw_fit(
            p,
            &format!("{} tracks", pl.track_ids.len()),
            x + 26.0 * v,
            y + 33.0 * v,
            12.0,
            fit_w,
            muted,
        );
        text.draw_right(p, &dur, right.right() - 20.0 * v, y + 15.0 * v, 12.5, muted);
        y += pitch;
    }

    y += 10.0 * v;
    p.line(
        Point::new(x, y),
        Point::new(right.right() - 20.0 * v, y),
        1.0,
        line_c,
    );
    y += 32.0 * v;
    text.draw(p, app.locale.tr("subtitles"), x, y, 16.0, ink);
    y += 22.0 * v;
    // Show subtitle tracks for the current item when it has any,
    // else for the first video in the library (labeled as such).
    let (owner, tracks) = subtitle_owner(app);
    if let Some(owner) = owner {
        text.draw_fit(p, &owner, x, y, 12.5, inner_w, muted);
        y += 10.0 * v;
        for (i, sub) in tracks.iter().enumerate() {
            let active = app.player.subtitles.active == Some(i)
                && app
                    .player
                    .current(&app.library)
                    .map(|t| t.title.clone())
                    .as_deref()
                    == Some(owner.as_str());
            let row = Rect::new(x, y, inner_w, 30.0 * v);
            suite::list_row(p, row, &suite::palette(app.theme.kind), false, active);
            pill(
                p,
                text,
                "CC",
                x + 6.0 * v,
                y + (30.0 * v - pill_h()) / 2.0,
                if active {
                    CRAB
                } else if app.theme.kind == ThemeKind::Light {
                    NAVY
                } else {
                    Color::WHITE.with_alpha(38)
                },
                Color::WHITE,
            );
            let row_label = if active {
                match app.cue_truncation_notice() {
                    Some(notice) => format!("{} - {notice}", sub.label),
                    None => sub.label.clone(),
                }
            } else {
                sub.label.clone()
            };
            text.draw_fit(
                p,
                &row_label,
                x + 6.0 * v + pill_w(text, "CC") + 10.0 * v,
                y + 20.0 * v,
                13.0,
                inner_w - pill_w(text, "CC") - 24.0 * v,
                ink,
            );
            y += 36.0 * v;
        }
    } else {
        text.draw(p, app.locale.tr("no_subtitles"), x, y, 12.5, muted);
    }
}

fn subtitle_owner(app: &App) -> (Option<String>, Vec<crabby_media::SubtitleTrack>) {
    if let Some(current) = app.player.current(&app.library) {
        if !current.subtitles.is_empty() {
            return (Some(current.title.clone()), current.subtitles.clone());
        }
    }
    for track in app.library.tracks() {
        if !track.subtitles.is_empty() {
            return (Some(track.title.clone()), track.subtitles.clone());
        }
    }
    (None, Vec::new())
}

fn draw_nowbar(
    app: &App,
    text: &Text,
    p: &mut Painter,
    w: f32,
    h: f32,
    ink: Color,
    muted: Color,
    line_c: Color,
    dark: bool,
    glass: bool,
) {
    let v = layout_s();
    let mp = media_palette(app.theme.kind);
    // Floating glass player bar: inset, shadow, clipped corners.
    let bar = player_bar_rect(w, h);
    let rad = card_radius() + 4.0 * v;
    p.rounded_rect(
        Rect::new(bar.x(), bar.y() + 4.0 * v, bar.width(), bar.height()),
        rad,
        mp.shadow,
    );
    if glass {
        p.glass_panel(bar, rad, mp.chrome, 7.0);
    } else if dark {
        p.rounded_rect_gradient(bar, rad, mp.chrome_bottom, mp.chrome);
    } else {
        p.rounded_rect_gradient(
            bar,
            rad,
            Color::rgb(0xf4, 0xec, 0xdc).lerp(TEAL_DEEP, 0.07),
            Color::rgb(0xe9, 0xdf, 0xc9).lerp(TEAL_DEEP, 0.10),
        );
    }
    p.border(
        bar,
        rad,
        1.0,
        if glass || dark {
            mp.teal.with_alpha(110)
        } else {
            line_c
        },
    );
    // Teal sheen along the top edge of the floating bar.
    p.rounded_rect(
        Rect::new(bar.x() + rad, bar.y() + 1.0, bar.width() - rad * 2.0, 2.0),
        1.0,
        mp.teal.with_alpha(if glass || dark { 150 } else { 90 }),
    );
    let bar_ink = if glass || dark { Color::WHITE } else { ink };
    let bar_muted = if glass || dark {
        Color::WHITE.with_alpha(185)
    } else {
        muted
    };

    let current = app.player.current(&app.library).cloned();
    // Album art tile: real embedded/folder cover when the
    // track has one (decoded, center-cropped square), else a
    // generated gradient + glyph (never a fake cover).
    let art = Rect::new(bar.x() + 14.0 * v, bar.y() + 14.0 * v, 76.0 * v, 76.0 * v);
    let cover = current.as_ref().and_then(|t| {
        let mut cache = app.cover_img.borrow_mut();
        if cache.as_ref().map(|(id, _)| *id) != Some(t.id) {
            let img = t.cover.as_ref().and_then(|art| {
                render::decode_image(&art.bytes).ok().map(|img| {
                    let side = img.width.min(img.height).max(1);
                    let x0 = (img.width - side) / 2;
                    let y0 = (img.height - side) / 2;
                    let mut pixels = Vec::with_capacity((side * side) as usize);
                    for yy in 0..side {
                        for xx in 0..side {
                            pixels.push(img.pixel(x0 + xx, y0 + yy));
                        }
                    }
                    render::image::Image::new(side, side, pixels).thumbnail(168, 168)
                })
            });
            *cache = Some((t.id, img));
        }
        cache.as_ref().and_then(|(_, img)| img.clone())
    });
    match cover {
        Some(img) => {
            p.rounded_rect(art, card_radius(), NAVY);
            p.image_rect(&img, art);
        }
        None => {
            p.rounded_rect_gradient(art, card_radius(), mp.sidebar, mp.teal);
            match current.as_ref().map(|t| t.kind) {
                Some(MediaKind::Video) => {
                    icon_film(p, art.center().x, art.center().y, 22.0 * v, Color::WHITE)
                }
                _ => icon_note(p, art.center().x, art.center().y, 22.0 * v, Color::WHITE),
            }
        }
    }
    let (title, artist) = match &current {
        Some(t) => (t.title.clone(), t.display_artist().to_string()),
        None => ("Nothing playing".to_string(), "Pick a track".to_string()),
    };
    let meta_x = art.right() + 16.0 * v;
    // Title/artist fit between the art tile and the transport.
    let meta_w = (transport_cx(w) - 160.0 * v - meta_x).max(80.0);
    text.draw_fit(p, &title, meta_x, bar.y() + 40.0 * v, 16.0, meta_w, bar_ink);
    text.draw_fit(
        p,
        &artist,
        meta_x,
        bar.y() + 61.0 * v,
        13.0,
        meta_w,
        bar_muted,
    );
    let state_word = match app.player.state {
        PlaybackState::Playing => "Playing",
        PlaybackState::Paused => "Paused",
        PlaybackState::Stopped => "Stopped",
    };
    let state_label = if app.demo {
        format!("{state_word} - stub output")
    } else if app.player.output.is_real() {
        state_word.to_string()
    } else {
        format!("{state_word} - decode only")
    };
    let state_label = state_label.as_str();
    pill(
        p,
        text,
        state_label,
        meta_x,
        bar.y() + 70.0 * v,
        CRAB,
        Color::WHITE,
    );

    // Transport
    let cx = transport_cx(w);
    let cy = transport_cy(h);
    let shuffle_c = if app.player.shuffle { CRAB } else { bar_muted };
    icon_shuffle(p, cx - 128.0 * v, cy, 13.0 * v, shuffle_c);
    icon_next(p, cx - 72.0 * v, cy, 15.0 * v, bar_ink, true);
    let pr = play_rect(w, h);
    p.circle(pr.center(), pr.width() / 2.0, CRAB);
    if app.player.state == PlaybackState::Playing {
        icon_pause(p, pr.center().x, pr.center().y, 13.0 * v, Color::WHITE);
    } else {
        icon_play(p, pr.center().x + v, pr.center().y, 13.0 * v, Color::WHITE);
    }
    icon_next(p, cx + 72.0 * v, cy, 15.0 * v, bar_ink, false);
    let repeat_c = if app.player.repeat != RepeatMode::Off {
        CRAB
    } else {
        bar_muted
    };
    icon_repeat(p, cx + 128.0 * v, cy, 13.0 * v, repeat_c);
    if app.player.repeat == RepeatMode::One {
        text.draw(p, "1", cx + 138.0 * v, cy - 8.0 * v, 11.0, CRAB);
    }

    // Progress: decoded waveform when the engine has one, else a
    // plain progress track (demo / indexed-only / video).
    let prog = progress_rect(w, h);
    let frac = app.player.progress(&app.library);
    match app.player.output.waveform() {
        Some(peaks) if !peaks.is_empty() => {
            let mid_y = prog.y() + 7.0 * v;
            let max_half = 13.0 * v;
            let bar_w = prog.width() / peaks.len() as f32;
            for (i, (lo, hi)) in peaks.iter().enumerate() {
                let x = prog.x() + i as f32 * bar_w;
                let played = frac
                    .map(|f| (i as f32 / peaks.len() as f32) < f)
                    .unwrap_or(false);
                let color = if played {
                    CRAB
                } else {
                    bar_muted.with_alpha(110)
                };
                let top = mid_y - hi.clamp(0.0, 1.0) * max_half;
                let bottom = mid_y - lo.clamp(-1.0, 0.0) * max_half;
                let height = (bottom - top).max(1.5);
                p.fill_rect(Rect::new(x, top, (bar_w * 0.7).max(1.0), height), color);
            }
            if let Some(f) = frac {
                let x = prog.x() + prog.width() * f;
                p.line(
                    Point::new(x, prog.y() - 6.0 * v),
                    Point::new(x, prog.y() + 20.0 * v),
                    2.0,
                    CRAB,
                );
            }
        }
        _ => {
            let track_y = prog.y() + 5.0 * v;
            p.rounded_rect(
                Rect::new(prog.x(), track_y, prog.width(), 5.0 * v),
                2.5,
                bar_muted.with_alpha(90),
            );
            if let Some(frac) = frac {
                let fill_w = (prog.width() * frac).max(5.0);
                p.rounded_rect(Rect::new(prog.x(), track_y, fill_w, 5.0 * v), 2.5, mp.teal);
                p.circle(
                    Point::new(prog.x() + fill_w, track_y + 2.5 * v),
                    7.0 * v,
                    CRAB,
                );
            }
        }
    }
    text.draw(
        p,
        &format_duration(Some(app.player.position_secs)),
        prog.x(),
        prog.y() + 30.0 * v,
        12.0,
        bar_muted,
    );
    let total = current
        .as_ref()
        .map(|t| t.duration_label())
        .unwrap_or_else(|| "--:--".to_string());
    text.draw_right(
        p,
        &total,
        prog.right(),
        prog.y() + 30.0 * v,
        12.0,
        bar_muted,
    );
    // Active lyric line, centered in the progress column;
    // size honours the subtitle/lyric scale setting.
    if let Some(lyric) = app.current_lyric() {
        let size = 12.5 * f32::from(app.player.settings.subtitle_scale_pct) / 100.0;
        let w_lyric = text.width(&lyric, size);
        let x = (prog.center().x - w_lyric / 2.0).max(prog.x() + 44.0 * v);
        text.draw_fit(
            p,
            &lyric,
            x,
            prog.y() + 30.0 * v,
            size,
            (prog.width() - 88.0 * v).max(40.0),
            bar_ink,
        );
    }

    // Right cluster: subtitles, volume, output honesty
    let rx = cluster_x(w);
    let sub_label = match &current {
        Some(t) if !t.subtitles.is_empty() => {
            let label = app.player.subtitles.label(&t.subtitles);
            match app.cue_truncation_notice() {
                Some(notice) => format!("{label} - {notice}"),
                None => label,
            }
        }
        _ => "Subtitles: none for this track".to_string(),
    };
    pill(
        p,
        text,
        "CC",
        rx,
        bar.y() + 12.0 * v,
        if dark || glass {
            Color::WHITE.with_alpha(38)
        } else {
            NAVY
        },
        Color::WHITE,
    );
    text.draw_fit(
        p,
        &sub_label,
        rx + pill_w(text, "CC") + 10.0 * v,
        bar.y() + 27.0 * v,
        12.5,
        300.0 * v - pill_w(text, "CC") - 30.0 * v,
        bar_muted,
    );
    icon_volume(p, rx + 14.0 * v, bar.y() + 54.0 * v, 13.0 * v, bar_muted);
    let vol = Rect::new(rx + 40.0 * v, bar.y() + 51.0 * v, 120.0 * v, 5.0 * v);
    p.rounded_rect(vol, 2.5, bar_muted.with_alpha(90));
    let level = if app.player.muted {
        0.0
    } else {
        app.player.volume
    };
    p.rounded_rect(
        Rect::new(vol.x(), vol.y(), (vol.width() * level).max(0.0), 5.0 * v),
        2.5,
        CRAB,
    );
    text.draw(
        p,
        if app.player.muted { "Muted" } else { "Volume" },
        rx + 172.0 * v,
        bar.y() + 58.0 * v,
        12.0,
        bar_muted,
    );
    text.draw_fit(
        p,
        &app.player.output.label(),
        rx,
        bar.y() + 86.0 * v,
        11.5,
        280.0 * v,
        bar_muted,
    );
}

// ---------- input ----------
fn click(app: &mut App, x: f32, y: f32, w: f32, h: f32) {
    let pt = Point::new(x, y);
    for (i, kind) in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass]
        .iter()
        .enumerate()
    {
        if theme_seg_rect(w, i).contains(pt) {
            app.theme = match kind {
                ThemeKind::Light => suite::theme_for(ThemeKind::Light).with_accent(CRAB),
                ThemeKind::Dark => suite::theme_for(ThemeKind::Dark).with_accent(CRAB),
                ThemeKind::Glass => suite::theme_for(ThemeKind::Glass),
            };
            return;
        }
    }
    let views = [
        View::Library,
        View::Songs,
        View::Videos,
        View::Albums,
        View::Artists,
        View::Playlists,
        View::Recent,
        View::Smart,
        View::Settings,
    ];
    if search_rect(w).contains(pt) {
        app.search_focus = true;
        return;
    }
    app.search_focus = false;
    for (i, view) in views.iter().enumerate() {
        if nav_rect_for(w, i).contains(pt) {
            app.view = *view;
            app.scroll = 0;
            return;
        }
    }
    // Settings rows: click selects + adjusts forward
    // (Right-click semantics via keyboard Left for reverse).
    if app.view == View::Settings {
        let main = main_rect(w, h);
        let rows = app.settings_rows().len();
        let top = main.y() + 92.0 * layout_s();
        let rh = ((main.bottom() - top - 12.0 * layout_s()) / rows as f32).min(row_h());
        if main.contains(pt) && y >= top {
            let idx = ((y - top) / rh) as usize;
            if idx < rows {
                app.settings_selected = idx;
                app.adjust_setting(idx, 1);
            }
        }
        return;
    }
    // Action chips (not drawn in Smart view, which has cards).
    if app.view != View::Smart {
        let main = main_rect(w, h);
        for i in 0..action_labels(app.locale, app.view).len() {
            let r = action_chip_rect(main, i);
            if r.right() <= main.right() - 16.0 && r.contains(pt) {
                app.action(i);
                return;
            }
        }
    }
    // Transport
    let v = layout_s();
    let cx = transport_cx(w);
    let cy = transport_cy(h);
    let near = |tx: f32, ty: f32, r: f32| (x - tx).abs() < r && (y - ty).abs() < r;
    if play_rect(w, h).contains(pt) {
        app.player.toggle(&app.library, &mut app.recent, now_secs());
        return;
    }
    if near(cx - 72.0 * v, cy, 24.0 * v) {
        app.player
            .previous(&app.library, &mut app.recent, now_secs());
        app.selected = app.player.current_id();
        return;
    }
    if near(cx + 72.0 * v, cy, 24.0 * v) {
        app.player.next(&app.library, &mut app.recent, now_secs());
        app.selected = app.player.current_id();
        return;
    }
    if near(cx - 128.0 * v, cy, 24.0 * v) {
        let on = !app.player.shuffle;
        app.player.set_shuffle(on);
        app.mark_state_dirty();
        app.status = if on {
            "Shuffle on".into()
        } else {
            "Shuffle off".into()
        };
        return;
    }
    if near(cx + 128.0 * v, cy, 24.0 * v) {
        app.player.repeat = app.player.repeat.cycle();
        app.status = app.player.repeat.label().into();
        app.mark_state_dirty();
        return;
    }
    let prog = progress_rect(w, h);
    if prog.contains(pt) {
        if let Some(duration) = app
            .player
            .current(&app.library)
            .and_then(|t| t.duration_secs)
        {
            let frac = ((x - prog.x()) / prog.width()).clamp(0.0, 1.0) as f64;
            app.player.seek(&app.library, duration * frac);
            app.mark_state_dirty();
        }
        return;
    }
    // Volume bar + mute toggle on the speaker icon.
    let vol = volume_hit_rect(w, h);
    if vol.contains(pt) {
        app.player
            .set_volume(((x - vol.x()) / vol.width()).clamp(0.0, 1.0));
        app.mark_state_dirty();
        return;
    }
    if mute_hit_rect(w, h).contains(pt) {
        app.player.toggle_mute();
        app.status = if app.player.muted {
            "Muted".into()
        } else {
            "Sound on".into()
        };
        app.mark_state_dirty();
        return;
    }
    // CC pill cycles subtitle tracks for the current item.
    if cc_hit_rect(w, h).contains(pt) {
        let count = app
            .player
            .current(&app.library)
            .map(|t| t.subtitles.len())
            .unwrap_or(0);
        if count == 0 {
            app.status = "No subtitle tracks for the current item.".into();
        } else {
            app.player.subtitles.cycle(count);
            let label = app
                .player
                .current(&app.library)
                .map(|t| app.player.subtitles.label(&t.subtitles))
                .unwrap_or_default();
            // Load the newly selected sheet now so a capped
            // track is named in the status immediately, not
            // only once a cue happens to be on screen.
            let _ = app.current_cue();
            app.status = match app.cue_truncation_notice() {
                Some(notice) => format!("{label} - {notice}"),
                None => label,
            };
        }
        return;
    }
    // Smart playlist cards + rows.
    if app.view == View::Smart {
        let main = main_rect(w, h);
        for i in 0..app.smart.len() {
            if smart_card_rect(main, i).contains(pt) {
                app.smart_selected = i;
                app.selected = app.smart_ids().first().copied();
                return;
            }
        }
        let list_top = smart_list_top(main);
        if main.contains(pt) && y >= list_top + 12.0 * layout_s() {
            let idx =
                app.scroll + ((y - (list_top + 12.0 * layout_s())) / (34.0 * layout_s())) as usize;
            let visible = app.visible();
            if let Some(track) = visible.get(idx) {
                let id = track.id;
                let double = matches!(
                    app.last_click,
                    Some((last_id, at)) if last_id == id && at.elapsed() < Duration::from_millis(450)
                );
                app.selected = Some(id);
                app.last_click = Some((id, Instant::now()));
                if double {
                    app.play_track(id);
                }
            }
        }
        return;
    }
    // Album/artist cards + Library hero: click selects the
    // group's first track, second click plays it (same
    // semantics as rows). Geometry helpers shared with draw.
    if matches!(app.view, View::Albums | View::Artists)
        || (app.view == View::Library && app.query.is_empty())
    {
        let main = main_rect(w, h);
        let visible = app.visible();
        let select_group = |app: &mut App, ids: &[u64]| {
            if let Some(&id) = ids.first() {
                let double = matches!(
                    app.last_click,
                    Some((last_id, at)) if last_id == id && at.elapsed() < Duration::from_millis(450)
                );
                app.selected = Some(id);
                app.last_click = Some((id, Instant::now()));
                if double {
                    app.play_track(id);
                }
            }
        };
        if app.view == View::Library {
            if hero_h(app.view, true, main) > 0.0 {
                let groups = group_media_cards(View::Albums, &visible);
                let count = groups.len().min(4);
                for (i, group) in groups.iter().take(count).enumerate() {
                    if hero_card_rect(main, i, count).contains(pt) {
                        let ids = group.ids.clone();
                        select_group(app, &ids);
                        return;
                    }
                }
            }
        } else {
            let panel_h = match app.player.current(&app.library) {
                Some(t) if !app.demo && t.kind == MediaKind::Video => {
                    (main.height() * 0.58).min(400.0)
                }
                _ => 0.0,
            };
            let groups = group_media_cards(app.view, &visible);
            let (top, cols, cw, ch, gap, max_visible) =
                card_grid_layout(main, panel_h, groups.len());
            let start = app.scroll.min(groups.len().saturating_sub(1));
            for (i, group) in groups.iter().skip(start).take(max_visible).enumerate() {
                if card_rect(main, top, i, cols, cw, ch, gap).contains(pt) {
                    let ids = group.ids.clone();
                    select_group(app, &ids);
                    return;
                }
            }
            return;
        }
    }
    // Rows: click selects, second click on same row plays.
    let main = main_rect(w, h);
    let rows_y = rows_top_for(main, hero_h(app.view, app.query.is_empty(), main));
    if main.contains(pt) && y >= rows_y {
        let idx = app.scroll + ((y - rows_y) / row_h()) as usize;
        let visible = app.visible();
        if let Some(track) = visible.get(idx) {
            let id = track.id;
            let double = matches!(
                app.last_click,
                Some((last_id, at)) if last_id == id && at.elapsed() < Duration::from_millis(450)
            );
            app.selected = Some(id);
            app.last_click = Some((id, Instant::now()));
            if double {
                app.play_track(id);
            }
        }
    }
}

/// Headless decode check: prints codec/format/duration and, for
/// decodable files, exact decoded frame count + peak/RMS. Exit
/// code 0 = decoded (or indexed, for Opus), 1 = error.
fn probe(
    path: &std::path::Path,
    dump_pcm: Option<&std::path::Path>,
    resample_rate: Option<u32>,
    dump_frame: Option<&std::path::Path>,
) -> i32 {
    // Video containers probe as video first (frames + audio
    // track), so an AVI/MP4 reports its codec honestly instead
    // of only its sound.
    let head = crabby_media::bounded::open_regular_file(path).and_then(|mut f| {
        use std::io::Read;
        let mut buf = vec![0u8; 16];
        let n = f.read(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    });
    if let Ok(head) = head {
        if crabby_media::looks_like_isobmff(&head) {
            // Container probe lines (brands/tracks/metadata/
            // chapters/layout) for MP4 and audio-only M4A
            // alike; decoding status follows below.
            if let Ok(info) = crabby_media::probe_mp4_path(path) {
                for line in info.summary_lines() {
                    println!("{}: {line}", path.display());
                }
                // Embedded text-subtitle cues extract from the
                // sample tables even though A/V does not decode.
                if info.subtitle_tracks().next().is_some() {
                    match crabby_media::read_file_capped(path, crabby_media::MAX_VIDEO_FILE_BYTES)
                        .map_err(|e| e.to_string())
                        .and_then(|data| {
                            crabby_media::extract_mp4_subtitle_cues(&data)
                                .map_err(|e| e.to_string())
                        }) {
                        Ok(extraction) => {
                            for track in &extraction.tracks {
                                println!(
                                    "{}: embedded subtitles track {} ({}): {} cue(s)",
                                    path.display(),
                                    track.track_id,
                                    track.sample_entry,
                                    track.cues.len()
                                );
                            }
                            for skipped in &extraction.skipped_tracks {
                                println!(
                                    "{}: embedded subtitles track {} ({}): not extracted ({})",
                                    path.display(),
                                    skipped.track_id,
                                    skipped.sample_entry,
                                    skipped.reason
                                );
                            }
                            if extraction.truncated {
                                println!(
                                    "{}: embedded subtitle extraction truncated (sample bytes past end of file)",
                                    path.display()
                                );
                            }
                            if extraction.cues_truncated {
                                println!(
                                    "{}: embedded subtitle cues truncated at cap ({} cue(s) dropped in total)",
                                    path.display(),
                                    extraction.dropped_cues
                                );
                            } else if extraction.dropped_cues > 0 {
                                println!(
                                    "{}: embedded subtitle cue(s) dropped instead of shown ({})",
                                    path.display(),
                                    extraction.dropped_cues
                                );
                            }
                            for warning in &extraction.warnings {
                                println!(
                                    "{}: embedded subtitle warning: {warning}",
                                    path.display()
                                );
                            }
                        }
                        Err(e) => {
                            println!(
                                "{}: embedded subtitle extraction failed: {e}",
                                path.display()
                            );
                        }
                    }
                }
            }
        }
        if crabby_media::looks_like_video_container(&head) {
            if let Ok(dec) = open_video(path) {
                let info = dec.info();
                if let Some(mkv) = &info.matroska {
                    // Probe-level demux: real container/track/
                    // chapter/duration info, no frame index.
                    for line in mkv.summary_lines() {
                        println!("{}: {line}", path.display());
                    }
                    // Embedded text-subtitle cues are extracted
                    // from Clusters even though frames do not decode.
                    match crabby_media::read_file_capped(path, crabby_media::MAX_VIDEO_FILE_BYTES)
                        .map_err(|e| e.to_string())
                        .and_then(|data| {
                            crabby_media::extract_subtitle_cues(&data).map_err(|e| e.to_string())
                        }) {
                        Ok(extraction) => {
                            for track in &extraction.tracks {
                                println!(
                                    "{}: embedded subtitles track {} ({}): {} cue(s)",
                                    path.display(),
                                    track.track_number,
                                    track.codec_id,
                                    track.cues.len()
                                );
                            }
                            for skipped in &extraction.skipped_tracks {
                                println!(
                                    "{}: embedded subtitles track {} ({}): not extracted ({})",
                                    path.display(),
                                    skipped.track_number,
                                    skipped.codec_id,
                                    skipped.reason
                                );
                            }
                            if extraction.truncated {
                                println!(
                                    "{}: embedded subtitle extraction truncated (buffer ended inside the container)",
                                    path.display()
                                );
                            }
                            if extraction.dropped_cues > 0 {
                                println!(
                                    "{}: embedded subtitle cue(s) dropped instead of shown ({})",
                                    path.display(),
                                    extraction.dropped_cues
                                );
                            }
                        }
                        Err(e) => {
                            println!(
                                "{}: embedded subtitle extraction failed: {e}",
                                path.display()
                            );
                        }
                    }
                    // Fall through to the generic video report:
                    // frames are indexed and MJPEG/H.264-I
                    // decode, audio may be decodable.
                }
                println!(
                    "{}: {} {} ({}), {}x{}, {:.2} fps, {} frames, duration {}",
                    path.display(),
                    info.container,
                    info.codec,
                    info.fourcc,
                    info.width,
                    info.height,
                    info.fps,
                    info.frame_count,
                    format_duration(Some(info.duration_secs)),
                );
                match &info.audio {
                    Some(a) => println!(
                        "audio: {} {} Hz {} ch{}",
                        a.codec,
                        a.sample_rate,
                        a.channels,
                        if a.decodable {
                            " (decodable)"
                        } else {
                            " (not decoded yet)"
                        }
                    ),
                    None => println!("audio: none"),
                }
                if !info.decodable {
                    // Fall through to the generic video report:
                    // frames are indexed and MJPEG/H.264-I
                    // decode, audio may be decodable.
                }
                if info.frame_count == 0 {
                    println!("indexed only: container has no video frames");
                    return 0;
                }
                // Decode first/middle/last frames as a sanity check.
                let mut checksum = 0u64;
                for idx in [0, info.frame_count / 2, info.frame_count - 1] {
                    match dec.decode_frame(idx) {
                        Ok(img) => {
                            checksum = checksum
                                .wrapping_add(img.pixels.iter().map(|p| *p as u64).sum::<u64>());
                            if idx == info.frame_count / 2 {
                                if let Some(out) = dump_frame {
                                    let mut ppm =
                                        format!("P6\n{} {}\n255\n", img.width, img.height)
                                            .into_bytes();
                                    for px in &img.pixels {
                                        ppm.extend_from_slice(&[
                                            ((px >> 16) & 0xff) as u8,
                                            ((px >> 8) & 0xff) as u8,
                                            (px & 0xff) as u8,
                                        ]);
                                    }
                                    match std::fs::write(out, &ppm) {
                                        Ok(()) => println!(
                                            "wrote frame {idx} ({}x{}) to {}",
                                            img.width,
                                            img.height,
                                            out.display()
                                        ),
                                        Err(e) => {
                                            eprintln!("cannot write {}: {e}", out.display());
                                            return 1;
                                        }
                                    }
                                }
                            }
                        }
                        Err(crabby_media::DecodeError::Unsupported(m)) => {
                            // Inter frames in a partially
                            // decodable stream are named, not
                            // a probe failure.
                            println!("frame {idx} not decoded: {m}");
                        }
                        Err(e) => {
                            eprintln!("frame {idx} decode error: {e}");
                            return 1;
                        }
                    }
                }
                println!("decoded sample frames ok, pixel checksum {checksum:016x}");
                return 0;
            }
        }
    }
    match crabby_media::probe_audio(path) {
        Ok(info) => {
            println!(
                "{}: {} {} Hz {} ch, {} frames, duration {}",
                path.display(),
                info.codec,
                info.format.sample_rate,
                info.format.channels,
                info.total_frames
                    .map(|f| f.to_string())
                    .unwrap_or_else(|| "unknown".into()),
                format_duration(info.duration_secs),
            );
            if !info.decodable {
                println!(
                    "indexed only: {}",
                    info.unsupported_reason
                        .as_deref()
                        .unwrap_or("PCM synthesis not implemented")
                );
                return 0;
            }
            match crabby_media::open_decoder(path) {
                Ok(mut dec) => {
                    let channels = info.format.channels.max(1) as usize;
                    let mut resampler = resample_rate.map(|rate| {
                        crabby_media::Resampler::new(info.format.sample_rate, rate, channels)
                    });
                    if let Some(rate) = resample_rate {
                        println!(
                            "resampling {} -> {} Hz (windowed-sinc)",
                            info.format.sample_rate, rate
                        );
                    }
                    // Stats/dump describe the resampled stream
                    // when --resample is given, decoded otherwise.
                    let mut buf: Vec<f32> = Vec::new();
                    let mut converted: Vec<f32> = Vec::new();
                    // Stream the PCM dump to disk: buffering a
                    // whole (possibly streaming-WAV, uncapped)
                    // decode in RAM is a memory DoS. On decode
                    // error the partial dump is removed below.
                    let mut dump_writer = match dump_pcm {
                        Some(out) => match std::fs::File::create(out) {
                            Ok(f) => Some(std::io::BufWriter::new(f)),
                            Err(e) => {
                                eprintln!("cannot write {}: {e}", out.display());
                                return 1;
                            }
                        },
                        None => None,
                    };
                    let mut dump_bytes = 0u64;
                    let mut dump_error: Option<std::io::Error> = None;
                    let (mut frames, mut peak, mut sum_sq) = (0u64, 0.0f32, 0.0f64);
                    let mut account =
                        |samples: &[f32],
                         dump_writer: &mut Option<std::io::BufWriter<std::fs::File>>,
                         dump_bytes: &mut u64,
                         dump_error: &mut Option<std::io::Error>| {
                            use std::io::Write;
                            frames += (samples.len() / channels) as u64;
                            for &s in samples {
                                peak = peak.max(s.abs());
                                sum_sq += (s as f64) * (s as f64);
                                if let Some(w) = dump_writer.as_mut() {
                                    if dump_error.is_none() {
                                        match w.write_all(&s.to_le_bytes()) {
                                            Ok(()) => *dump_bytes += 4,
                                            Err(e) => *dump_error = Some(e),
                                        }
                                    }
                                }
                            }
                        };
                    loop {
                        buf.clear();
                        match dec.read_frames(&mut buf, 16384) {
                            Ok(0) => {
                                if let Some(r) = &mut resampler {
                                    converted.clear();
                                    r.finish(&mut converted);
                                    let tail = std::mem::take(&mut converted);
                                    account(
                                        &tail,
                                        &mut dump_writer,
                                        &mut dump_bytes,
                                        &mut dump_error,
                                    );
                                }
                                break;
                            }
                            Ok(_) => {
                                if let Some(r) = &mut resampler {
                                    converted.clear();
                                    r.process(&buf, &mut converted);
                                    let chunk = std::mem::take(&mut converted);
                                    account(
                                        &chunk,
                                        &mut dump_writer,
                                        &mut dump_bytes,
                                        &mut dump_error,
                                    );
                                } else {
                                    let chunk = std::mem::take(&mut buf);
                                    account(
                                        &chunk,
                                        &mut dump_writer,
                                        &mut dump_bytes,
                                        &mut dump_error,
                                    );
                                }
                            }
                            Err(e) => {
                                eprintln!("decode error after {frames} frames: {e}");
                                drop(dump_writer);
                                if let Some(out) = dump_pcm {
                                    let _ = std::fs::remove_file(out);
                                }
                                return 1;
                            }
                        }
                    }
                    let rms = if frames == 0 {
                        0.0
                    } else {
                        (sum_sq / (frames * channels as u64) as f64).sqrt()
                    };
                    println!("decoded {frames} frames, peak {peak:.4}, rms {rms:.4}");
                    if let Some(out) = dump_pcm {
                        use std::io::Write;
                        let flushed = dump_writer.take().map(|mut w| w.flush()).unwrap_or(Ok(()));
                        match dump_error.or_else(|| flushed.err()) {
                            None => println!(
                                "wrote {} f32le PCM bytes to {}",
                                dump_bytes,
                                out.display()
                            ),
                            Some(e) => {
                                eprintln!("cannot write {}: {e}", out.display());
                                let _ = std::fs::remove_file(out);
                                return 1;
                            }
                        }
                    }
                    0
                }
                Err(e) => {
                    eprintln!("{}: {e}", path.display());
                    1
                }
            }
        }
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            1
        }
    }
}

const HELP: &str = "\
Crabby Media - music/video library and player on the Crabby engine

Usage: crabby-media [folder ...] [--state PATH] [--no-state] [--locale en|fr|de|es]
       crabby-media --probe <file> [--resample <hz>] [--dump-pcm <f>]
                    [--dump-frame <f.ppm>]

  folder ...      Scan these folders (default: labeled demo catalog)
  --state <path>  Session state file: playlists, recent, queue and
                  position, volume, shuffle/repeat (default:
                  $CRABBY_MEDIA_STATE or ~/.local/share/crabby-media)
  --no-state      Do not load or save session state
  --probe <file>  Decode headlessly and print codec/duration/stats
  --playlist <f>  Parse an M3U/M3U8/PLS/XSPF playlist and report
                  how its entries resolve against scanned folders;
                  --export <out> also converts matched tracks
  --help          This text

In the window: click a row, double-click plays; action chips play,
queue next, and manage playlists; wheel/PageUp/PageDown scroll;
Ctrl+F search (Esc clears), Space play/pause when not searching,
Left/Right seek 10s, M mute, CC pill cycles subtitles. Real
folders restore the last session paused - never autoplay.
";

/// One keyboard action (extracted from the event loop so
/// render states and tests drive the real handler).
/// `primary` is the Ctrl/Cmd modifier. Transport keys are
/// inert while search is focused, so typing a query never
/// skips tracks or changes volume.
fn handle_key(app: &mut App, key: Key, primary: bool) {
    match key {
        Key::Char(c) if primary && c.eq_ignore_ascii_case(&'f') => {
            app.search_focus = true;
        }
        Key::Escape => {
            app.query.clear();
            app.search_focus = false;
            app.scroll = 0;
        }
        Key::Backspace if app.search_focus => {
            app.query.pop();
            app.scroll = 0;
        }
        Key::Space if !app.search_focus => {
            app.player.toggle(&app.library, &mut app.recent, now_secs());
            app.mark_state_dirty();
        }
        Key::Char(c) if !app.search_focus && c.eq_ignore_ascii_case(&'m') => {
            app.player.toggle_mute();
            app.status = if app.player.muted {
                "Muted".into()
            } else {
                "Sound on".into()
            };
            app.mark_state_dirty();
        }
        Key::Char(c) if !app.search_focus && c.eq_ignore_ascii_case(&'n') => {
            app.player.next(&app.library, &mut app.recent, now_secs());
            app.selected = app.player.current_id();
            app.mark_state_dirty();
        }
        Key::Char(c) if !app.search_focus && c.eq_ignore_ascii_case(&'p') => {
            app.player
                .previous(&app.library, &mut app.recent, now_secs());
            app.selected = app.player.current_id();
            app.mark_state_dirty();
        }
        Key::Char(c) if !app.search_focus && c.eq_ignore_ascii_case(&'s') => {
            let on = !app.player.shuffle;
            app.player.set_shuffle(on);
            app.status = if on {
                "Shuffle on".into()
            } else {
                "Shuffle off".into()
            };
            app.mark_state_dirty();
        }
        Key::Char(c) if !app.search_focus && c.eq_ignore_ascii_case(&'r') => {
            app.player.repeat = app.player.repeat.cycle();
            app.status = app.player.repeat.label().into();
            app.mark_state_dirty();
        }
        Key::Char(c) if !app.search_focus && (c == '+' || c == '=') => {
            let v = (app.player.volume + 0.05).clamp(0.0, 1.0);
            app.player.set_volume(v);
            app.status = format!("Volume {}%", (v * 100.0).round() as i32);
            app.mark_state_dirty();
        }
        Key::Char(c) if !app.search_focus && (c == '-' || c == '_') => {
            let v = (app.player.volume - 0.05).clamp(0.0, 1.0);
            app.player.set_volume(v);
            app.status = format!("Volume {}%", (v * 100.0).round() as i32);
            app.mark_state_dirty();
        }
        Key::Left if !app.search_focus && app.view == View::Settings => {
            let i = app.settings_selected;
            app.adjust_setting(i, -1);
        }
        Key::Right if !app.search_focus && app.view == View::Settings => {
            let i = app.settings_selected;
            app.adjust_setting(i, 1);
        }
        Key::Enter if !app.search_focus && app.view == View::Settings => {
            let i = app.settings_selected;
            app.adjust_setting(i, 1);
        }
        Key::Down | Key::Up if !app.search_focus && app.view == View::Settings => {
            let n = app.settings_rows().len();
            app.settings_selected = if key == Key::Down {
                (app.settings_selected + 1).min(n - 1)
            } else {
                app.settings_selected.saturating_sub(1)
            };
        }
        Key::Left if !app.search_focus => {
            let step = f64::from(app.player.settings.seek_step_secs);
            app.player.seek_by(&app.library, -step);
            app.mark_state_dirty();
        }
        Key::Right if !app.search_focus => {
            let step = f64::from(app.player.settings.seek_step_secs);
            app.player.seek_by(&app.library, step);
            app.mark_state_dirty();
        }
        Key::PageDown => {
            let len = app.visible().len();
            app.scroll = (app.scroll + 10).min(len.saturating_sub(1));
        }
        Key::PageUp => app.scroll = app.scroll.saturating_sub(10),
        Key::Enter if !app.search_focus => {
            if let Some(id) = app.selected {
                app.play_track(id);
            }
        }
        Key::Down | Key::Up if !app.search_focus => {
            let visible = app.visible();
            if !visible.is_empty() {
                let pos = app
                    .selected
                    .and_then(|id| visible.iter().position(|t| t.id == id))
                    .unwrap_or(0);
                let next = if key == Key::Down {
                    (pos + 1).min(visible.len() - 1)
                } else {
                    pos.saturating_sub(1)
                };
                app.selected = Some(visible[next].id);
                if next < app.scroll {
                    app.scroll = next;
                } else if next >= app.scroll + 8 {
                    app.scroll = next - 7;
                }
            }
        }
        _ => {}
    }
}

/// Screenshot render states (`CRABBY_MEDIA_RENDER_STATE`), the
/// same tested pattern as Clock/Archive/Backup: drive real
/// model state for Light/Dark/Glass gallery trios. Unknown
/// names are inert and return `false`.
fn apply_render_state(app: &mut App, state: Option<&str>) -> bool {
    match state {
        // Focused search with a query nothing matches: empty
        // list with the "No matches - Esc clears" hint.
        Some("search-no-matches") => {
            app.view = View::Songs;
            app.query = "xylophone-zzz".into();
            app.search_focus = true;
            app.scroll = 0;
            app.selected = None;
            app.status = "No matches - Esc clears the search.".into();
            true
        }
        // Shuffle + repeat-one transport with a full Up-next
        // queue (SHUFFLE pill, repeat "1" badge).
        Some("queue-shuffle") => {
            app.view = View::Library;
            app.query.clear();
            app.search_focus = false;
            app.scroll = 0;
            app.player.set_shuffle(true);
            app.player.repeat = RepeatMode::One;
            app.status = "Shuffle on - repeat one.".into();
            true
        }
        // Recently played view, populated by actually playing
        // the first few audio tracks through the player.
        Some("recent") => {
            app.view = View::Songs;
            app.query.clear();
            app.search_focus = false;
            let ids: Vec<u64> = app
                .library
                .tracks()
                .iter()
                .filter(|t| t.kind == MediaKind::Audio)
                .take(4)
                .map(|t| t.id)
                .collect();
            for id in ids {
                app.play_track(id);
            }
            app.view = View::Recent;
            app.scroll = 0;
            app.selected = app.player.current_id();
            app.status = "Recently played.".into();
            true
        }
        // Keyboard transport: selection moved with Down,
        // volume lowered with '-', shuffle toggled with S,
        // all through the real key handler.
        Some("keyboard") => {
            app.view = View::Songs;
            app.query.clear();
            app.search_focus = false;
            app.scroll = 0;
            app.selected = app.visible().first().map(|t| t.id);
            handle_key(app, Key::Down, false);
            handle_key(app, Key::Down, false);
            handle_key(app, Key::Char('-'), false);
            handle_key(app, Key::Char('-'), false);
            handle_key(app, Key::Char('s'), false);
            app.status = "Keyboard: Down selects, - volume, S shuffle.".into();
            true
        }
        Some("settings") => {
            app.view = View::Settings;
            app.query.clear();
            app.search_focus = false;
            // Drive real adjustments through the key handler.
            app.settings_selected = 0;
            handle_key(app, Key::Right, false);
            handle_key(app, Key::Down, false);
            handle_key(app, Key::Right, false);
            handle_key(app, Key::Right, false);
            handle_key(app, Key::Down, false);
            handle_key(app, Key::Down, false);
            handle_key(app, Key::Right, false);
            handle_key(app, Key::Down, false);
            handle_key(app, Key::Right, false);
            app.settings_selected = 4;
            app.status = "Settings apply and save immediately.".into();
            true
        }
        Some("locale-fr") => {
            app.locale = Locale::Fr;
            app.view = View::Library;
            app.status = "Bibliothèque (français).".into();
            true
        }
        _ => false,
    }
}

/// `--playlist <file> [--export <out.m3u8|.pls|.xspf>] [folder ...]`: parse a playlist
/// file and resolve it against a scan of the given folders
/// (default: the playlist's own folder). Read-only report:
/// matched, missing and remote entries are all named.
fn playlist_cli(args: &[String]) -> i32 {
    let Some(file) = args.get(1) else {
        eprintln!("usage: crabby-media --playlist <file.m3u8|file.pls|file.xspf> [--export <out>] [folder ...]");
        return 2;
    };
    let path = std::path::Path::new(file);
    // Bounded regular-file read: a FIFO would block and a
    // giant playlist would exhaust memory before the
    // parser's own byte cap ever applied.
    let text = match crabby_media::bounded::read_text_capped(
        path,
        crabby_media::playlist_io::MAX_PLAYLIST_BYTES as u64,
    ) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("crabby-media: reading {file}: {e}");
            return 1;
        }
    };
    let Some(format) = PlaylistFormat::detect(path, &text) else {
        eprintln!("crabby-media: {file} is not an M3U/M3U8, PLS or XSPF playlist");
        return 1;
    };
    let parsed = parse_playlist(&text, format);
    let base = path.parent().unwrap_or(std::path::Path::new("."));
    let mut export_out: Option<PathBuf> = None;
    let mut folder_args: Vec<PathBuf> = Vec::new();
    let mut rest = args[2..].iter();
    while let Some(arg) = rest.next() {
        if arg == "--export" {
            if export_out.is_some() {
                eprintln!("crabby-media: --export given twice");
                return 2;
            }
            match rest.next() {
                Some(out) => export_out = Some(PathBuf::from(out)),
                None => {
                    eprintln!("crabby-media: --export needs an output file");
                    return 2;
                }
            }
        } else if arg.starts_with('-') {
            eprintln!("crabby-media: unknown option {arg:?} (try --help)");
            return 2;
        } else {
            folder_args.push(PathBuf::from(arg));
        }
    }
    let folders: Vec<PathBuf> = if folder_args.is_empty() {
        vec![base.to_path_buf()]
    } else {
        folder_args
    };
    let mut library = Library::new();
    let scan = library.scan(&folders, &ScanOptions::default());
    let report = resolve_import(&parsed, base, &library);
    println!(
        "playlist {}{}: {} entries ({} scanned tracks)",
        parsed.name.as_deref().unwrap_or(file),
        if parsed.truncated {
            " (truncated at cap)"
        } else {
            ""
        },
        parsed.entries.len(),
        scan.audio + scan.video
    );
    for id in &report.track_ids {
        if let Some(track) = library.get(*id) {
            println!("  matched {} - {}", track.artist, track.title);
        }
    }
    for missing in &report.missing_paths {
        println!("  missing {}", missing.display());
    }
    for remote in &report.remote_locations {
        println!("  remote (not fetched) {remote}");
    }
    println!("{}", report.summary());
    if let Some(out) = export_out {
        // Convert: only matched tracks are written (missing and
        // remote entries were named above, never faked), paths
        // relative to the output file's folder.
        let out_format = PlaylistFormat::detect(&out, "");
        let Some(out_format) = out_format else {
            eprintln!("crabby-media: --export output must end .m3u8, .pls or .xspf");
            return 2;
        };
        let playlist = playlist_from_import(file, &parsed, &report);
        let out_base = out.parent().filter(|p| !p.as_os_str().is_empty());
        let exported = match out_format {
            PlaylistFormat::M3u => export_m3u(&playlist, &library, out_base),
            PlaylistFormat::Pls => export_pls(&playlist, &library, out_base),
            PlaylistFormat::Xspf => export_xspf(&playlist, &library, out_base),
        };
        // create_new: refuse to overwrite (including via a
        // symlink planted after any existence check).
        let write_result = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out)
            .and_then(|mut f| {
                use std::io::Write;
                f.write_all(exported.text.as_bytes())
            });
        match write_result {
            Ok(()) => println!(
                "exported {} tracks to {}{}",
                exported.written,
                out.display(),
                exported.loss_summary()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                eprintln!(
                    "crabby-media: {} already exists; not overwriting",
                    out.display()
                );
                return 1;
            }
            Err(e) => {
                eprintln!("crabby-media: writing {}: {e}", out.display());
                return 1;
            }
        }
    }
    0
}

struct ProbeArgs {
    file: String,
    dump_pcm: Option<PathBuf>,
    resample: Option<u32>,
    dump_frame: Option<PathBuf>,
}

/// Strict `--probe` parsing: unknown options, missing
/// values, duplicates, and out-of-range resample rates are
/// usage errors, never silently ignored.
fn parse_probe_args(args: &[String]) -> Result<ProbeArgs, String> {
    let file = args
        .get(1)
        .filter(|f| !f.starts_with('-'))
        .ok_or_else(|| {
            "usage: crabby-media --probe <file> [--resample <hz>] [--dump-pcm <file>] [--dump-frame <file.ppm>]"
                .to_string()
        })?
        .clone();
    let mut parsed = ProbeArgs {
        file,
        dump_pcm: None,
        resample: None,
        dump_frame: None,
    };
    let mut it = args[2..].iter();
    while let Some(arg) = it.next() {
        let slot_taken = match arg.as_str() {
            "--dump-pcm" => parsed.dump_pcm.is_some(),
            "--dump-frame" => parsed.dump_frame.is_some(),
            "--resample" => parsed.resample.is_some(),
            other => return Err(format!("unknown option {other:?} (try --help)")),
        };
        if slot_taken {
            return Err(format!("{arg} given twice"));
        }
        let value = it
            .next()
            .ok_or_else(|| format!("{arg} needs a value (try --help)"))?;
        match arg.as_str() {
            "--dump-pcm" => parsed.dump_pcm = Some(PathBuf::from(value)),
            "--dump-frame" => parsed.dump_frame = Some(PathBuf::from(value)),
            "--resample" => {
                let rate: u32 = value
                    .parse()
                    .map_err(|_| format!("--resample needs a rate in Hz, got {value:?}"))?;
                if !(4_000..=768_000).contains(&rate) {
                    return Err(format!("--resample rate {rate} Hz outside 4000..=768000"));
                }
                parsed.resample = Some(rate);
            }
            _ => unreachable!(),
        }
    }
    Ok(parsed)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{HELP}");
        return;
    }
    if args.first().map(|a| a == "--playlist").unwrap_or(false) {
        std::process::exit(playlist_cli(&args));
    }
    if args.first().map(|a| a == "--probe").unwrap_or(false) {
        match parse_probe_args(&args) {
            Ok(parsed) => std::process::exit(probe(
                std::path::Path::new(&parsed.file),
                parsed.dump_pcm.as_deref(),
                parsed.resample,
                parsed.dump_frame.as_deref(),
            )),
            Err(msg) => {
                eprintln!("crabby-media: {msg}");
                std::process::exit(2);
            }
        }
    }
    let view = match std::env::var("CRABBY_MEDIA_VIEW").as_deref() {
        Ok("songs") => View::Songs,
        Ok("videos") => View::Videos,
        Ok("albums") => View::Albums,
        Ok("artists") => View::Artists,
        Ok("playlists") => View::Playlists,
        Ok("recent") => View::Recent,
        Ok("smart") => View::Smart,
        Ok("settings") => View::Settings,
        _ => View::Library,
    };
    let kind = match std::env::var("CRABBY_MEDIA_THEME").as_deref() {
        Ok("dark") => ThemeKind::Dark,
        Ok("glass") => ThemeKind::Glass,
        _ => ThemeKind::Light,
    };
    let mut folders: Vec<PathBuf> = Vec::new();
    let mut state_path: Option<PathBuf> = persist::default_state_path();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--no-state" => state_path = None,
            "--locale" => match it.next() {
                Some(v) if matches!(v.as_str(), "en" | "fr" | "de" | "es") => {
                    std::env::set_var("CRABBY_MEDIA_LOCALE", v)
                }
                _ => {
                    eprintln!("crabby-media: --locale needs en|fr|de|es");
                    std::process::exit(2);
                }
            },
            "--state" => match it.next() {
                Some(path) if !path.is_empty() => state_path = Some(PathBuf::from(path)),
                _ => {
                    eprintln!("crabby-media: --state needs a path (try --help)");
                    std::process::exit(2);
                }
            },
            other if other.starts_with("--state=") => {
                let path = &other["--state=".len()..];
                if path.is_empty() {
                    eprintln!("crabby-media: --state needs a path (try --help)");
                    std::process::exit(2);
                }
                state_path = Some(PathBuf::from(path));
            }
            other if other.starts_with('-') => {
                eprintln!("crabby-media: unknown option {other:?} (try --help)");
                std::process::exit(2);
            }
            other => folders.push(PathBuf::from(other)),
        }
    }
    let mut app = App::new(view, kind, &folders, state_path);
    apply_render_state(
        &mut app,
        std::env::var("CRABBY_MEDIA_RENDER_STATE").ok().as_deref(),
    );
    let text = Text::load();

    if let Ok(path) = std::env::var("CRABBY_MEDIA_RENDER") {
        if let Ok(secs) = std::env::var("CRABBY_MEDIA_SEEK_SECS") {
            if let Ok(secs) = secs.parse::<f64>() {
                app.player.seek(&app.library, secs);
            }
        }
        // Let the engine decode/advance so screenshots show real
        // position + waveform, not the load instant.
        if let Ok(ms) = std::env::var("CRABBY_MEDIA_RENDER_DELAY_MS") {
            if let Ok(ms) = ms.parse::<u64>() {
                let started = Instant::now();
                let mut last = Instant::now();
                while started.elapsed() < Duration::from_millis(ms) {
                    std::thread::sleep(Duration::from_millis(16));
                    let dt = last.elapsed().as_secs_f64();
                    last = Instant::now();
                    app.player
                        .tick(&app.library, dt, &mut app.recent, now_secs());
                }
            }
        }
        // Display-scale QA (issue #11): logical window stays
        // 1280x800; framebuffer + painter scale grow with
        // CRABBY_UI_SCALE (125% -> 1600x1000, 150% -> 1920x1200).
        let logical = match std::env::var("CRABBY_MEDIA_RENDER_SIZE") {
            Ok(v) => match parse_render_size(&v) {
                Some(size) => size,
                None => {
                    eprintln!(
                        "crabby-media: CRABBY_MEDIA_RENDER_SIZE must be <w>x<h> (640-5120 x 480-2880), got {v:?}"
                    );
                    std::process::exit(2);
                }
            },
            Err(_) => (1280, 800),
        };
        let (w, h, scale) =
            render_dimensions_for(logical, crabby_suite_ui::current_density().ui_scale_pct);
        let mut fb = Framebuffer::new(w, h);
        draw(
            &app,
            &text,
            &mut fb,
            logical.0 as f32,
            logical.1 as f32,
            scale,
        );
        let mut ppm = format!("P6\n{w} {h}\n255\n").into_bytes();
        for px in fb.pixels() {
            ppm.extend_from_slice(&[
                ((px >> 16) & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                (px & 0xff) as u8,
            ]);
        }
        if let Some(parent) = PathBuf::from(&path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        std::fs::write(&path, ppm).expect("write render");
        println!("rendered {path} ({})", app.status);
        return;
    }

    let config = WindowConfig {
        title: "Crabby Media".into(),
        width: 1280,
        height: 800,
    };
    let mut window = match create_window(&config) {
        Ok(win) => win,
        Err(e) => {
            eprintln!("crabby-media: {e}");
            std::process::exit(1);
        }
    };
    let (mut w, mut h) = window.size();
    let mut last_tick = Instant::now();
    let mut fb = Framebuffer::new(w.max(1), h.max(1));
    let mut needs_draw = true;
    loop {
        let event = window.next_event(Duration::from_millis(250));
        let dt = last_tick.elapsed().as_secs_f64();
        last_tick = Instant::now();
        if app
            .player
            .tick(&app.library, dt, &mut app.recent, now_secs())
        {
            app.selected = app.player.current_id();
            app.mark_state_dirty();
            needs_draw = true;
        }
        app.state_tick();
        if event.is_some() {
            needs_draw = true;
        }
        match event {
            Some(Event::Close) => break,
            Some(Event::Resize { width, height }) => {
                w = width;
                h = height;
            }
            Some(Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            }) => click(&mut app, x as f32, y as f32, w as f32, h as f32),
            Some(Event::Wheel { delta_y, .. }) => {
                let len = app.visible().len();
                if delta_y > 0.0 {
                    app.scroll = (app.scroll + 3).min(len.saturating_sub(1));
                } else if delta_y < 0.0 {
                    app.scroll = app.scroll.saturating_sub(3);
                }
            }
            Some(Event::Text(s)) => {
                if app.search_focus {
                    for ch in s.chars() {
                        if !ch.is_control() {
                            app.query.push(ch);
                            app.scroll = 0;
                        }
                    }
                }
            }
            Some(Event::Key {
                key,
                pressed: true,
                modifiers,
            }) => handle_key(&mut app, key, modifiers.primary()),
            _ => {}
        }
        // Damage avoidance: a paused/stopped player with no
        // event changes nothing on screen, so skip the full
        // redraw + present (the 250ms timeout still ticks
        // state/session bookkeeping above).
        if !needs_draw && app.player.state != PlaybackState::Playing {
            continue;
        }
        needs_draw = false;
        let scale = window.scale_factor();
        let (pw, ph) = ((w as f32 * scale) as u32, (h as f32 * scale) as u32);
        if fb.width() != pw.max(1) || fb.height() != ph.max(1) {
            fb.resize(pw.max(1), ph.max(1));
        }
        draw(&app, &text, &mut fb, w as f32, h as f32, scale);
        window.present(fb.pixels(), pw, ph);
    }
    app.save_state_now();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_app() -> App {
        App::new(View::Library, ThemeKind::Light, &[], None)
    }

    #[test]
    fn render_dimensions_scale_framebuffer_not_logical_window() {
        // 100% is the historical headless size.
        assert_eq!(render_dimensions(100), (1280, 800, 1.0));
        // Issue #11 display-scale QA sizes: same 1280x800
        // logical window, larger physical framebuffer.
        assert_eq!(render_dimensions(125), (1600, 1000, 1.25));
        assert_eq!(render_dimensions(150), (1920, 1200, 1.5));
        // Aspect ratio is preserved at every scale.
        for pct in [75u16, 100, 125, 150, 200] {
            let (w, h, scale) = render_dimensions(pct);
            assert_eq!(w * 800, h * 1280, "aspect at {pct}%");
            assert!((scale - pct as f32 / 100.0).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn render_states_drive_search_queue_recent_and_unknown_is_inert() {
        // Unknown / absent states change nothing.
        let mut app = demo_app();
        let (view, query, shuffle) = (app.view, app.query.clone(), app.player.shuffle);
        assert!(!apply_render_state(&mut app, Some("no-such-state")));
        assert!(!apply_render_state(&mut app, None));
        assert_eq!(app.view, view);
        assert_eq!(app.query, query);
        assert_eq!(app.player.shuffle, shuffle);

        // Search with no matches: focused query, empty list.
        let mut app = demo_app();
        assert!(apply_render_state(&mut app, Some("search-no-matches")));
        assert_eq!(app.view, View::Songs);
        assert!(app.search_focus);
        assert!(!app.query.is_empty());
        assert!(app.visible().is_empty());

        // Shuffle + repeat-one with a non-empty Up-next queue.
        let mut app = demo_app();
        assert!(apply_render_state(&mut app, Some("queue-shuffle")));
        assert!(app.player.shuffle);
        assert_eq!(app.player.repeat, RepeatMode::One);
        assert!(!app.player.up_next(5).is_empty());
        assert!(app.player.current_id().is_some());

        // Settings: real key-driven adjustments applied.
        let mut app = demo_app();
        assert!(apply_render_state(&mut app, Some("settings")));
        assert_eq!(app.view, View::Settings);
        assert_eq!(app.player.settings.playback_speed, 1.25);
        assert_eq!(app.player.settings.crossfade_secs, 2.0);
        assert_eq!(app.settings_rows().len(), 14);
        assert!(app.visible().is_empty());

        // Recently played: playing tracks populates the view.
        let mut app = demo_app();
        assert!(apply_render_state(&mut app, Some("recent")));
        assert_eq!(app.view, View::Recent);
        assert!(app.recent.ids().len() >= 4);
        assert_eq!(app.visible().len(), app.recent.ids().len());
        assert_eq!(app.selected, app.player.current_id());

        // Keyboard state drives the real key handler.
        let mut app = demo_app();
        let volume = app.player.volume;
        assert!(apply_render_state(&mut app, Some("keyboard")));
        assert!(app.player.shuffle);
        assert!((app.player.volume - (volume - 0.10)).abs() < 1e-6);
        let visible = app.visible();
        assert_eq!(app.selected, Some(visible[2].id));
    }

    #[test]
    fn transport_keys_are_inert_while_search_focused() {
        let mut app = demo_app();
        app.search_focus = true;
        let (volume, shuffle, repeat) = (app.player.volume, app.player.shuffle, app.player.repeat);
        for key in [
            Key::Char('n'),
            Key::Char('p'),
            Key::Char('s'),
            Key::Char('r'),
            Key::Char('+'),
            Key::Char('-'),
            Key::Down,
        ] {
            handle_key(&mut app, key, false);
        }
        assert_eq!(app.player.volume, volume);
        assert_eq!(app.player.shuffle, shuffle);
        assert_eq!(app.player.repeat, repeat);
        // Unfocused, R cycles repeat and + raises volume.
        app.search_focus = false;
        handle_key(&mut app, Key::Char('r'), false);
        assert_ne!(app.player.repeat, repeat);
        handle_key(&mut app, Key::Char('+'), false);
        assert!(app.player.volume > volume);
    }
    #[test]
    fn probe_args_are_strict() {
        let ok =
            |v: &[&str]| parse_probe_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(ok(&["--probe", "a.wav"]).is_ok());
        assert!(ok(&["--probe", "a.wav", "--resample", "48000"]).is_ok());
        for bad in [
            vec!["--probe"],
            vec!["--probe", "--resample", "48000"],
            vec!["--probe", "a.wav", "--bogus"],
            vec!["--probe", "a.wav", "extra.wav"],
            vec!["--probe", "a.wav", "--resample"],
            vec!["--probe", "a.wav", "--resample", "fast"],
            vec!["--probe", "a.wav", "--resample", "0"],
            vec!["--probe", "a.wav", "--resample", "4000000000"],
            vec!["--probe", "a.wav", "--dump-pcm"],
            vec!["--probe", "a.wav", "--dump-pcm", "x", "--dump-pcm", "y"],
        ] {
            assert!(ok(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn truncation_status_states_first_wins_policy() {
        let status = App::truncation_status(42);
        assert!(status.contains("42 entries dropped"), "{status}");
        assert!(status.contains("first entries kept"), "{status}");
        assert!(status.contains("dropped on every save"), "{status}");
        // No wording implying rotation or blanket
        // oldest-first eviction: only recent (MRU-first)
        // drops its oldest entries.
        assert!(!status.contains("oldest"), "{status}");
        assert!(!status.contains("rotat"), "{status}");
    }

    #[test]
    fn render_size_parse_is_strict() {
        assert_eq!(parse_render_size("2560x1440"), Some((2560, 1440)));
        assert_eq!(parse_render_size("1366x768"), Some((1366, 768)));
        assert_eq!(parse_render_size("1280x800"), Some((1280, 800)));
        for bad in [
            "",
            "1280",
            "1280x",
            "x800",
            "1280X800",
            " 1280x800",
            "1280x800 ",
            "01280x800",
            "-1280x800",
            "+1280x800",
            "1280x800x1",
            "639x800",
            "1280x479",
            "5121x800",
            "1280x2881",
            "12.5x800",
            "abcxdef",
        ] {
            assert_eq!(parse_render_size(bad), None, "{bad:?}");
        }
        assert_eq!(render_dimensions_for((2560, 1440), 100), (2560, 1440, 1.0));
        assert_eq!(render_dimensions_for((1366, 768), 125), (1708, 960, 1.25));
    }

    #[test]
    fn card_grid_adapts_to_width() {
        // (window, expected cols at 100% density)
        for (w, h, want) in [
            (2560.0, 1440.0, 8usize),
            (1366.0, 768.0, 4),
            (1280.0, 800.0, 4),
        ] {
            let main = main_rect(w, h);
            let (top, cols, cw, ch, gap, max_visible) = card_grid_layout(main, 0.0, 64);
            assert_eq!(cols, want, "cols at {w}x{h}");
            assert!(cw > 120.0 && ch > 120.0, "card {cw}x{ch} at {w}");
            assert!(max_visible >= cols, "at least one row at {w}");
            // Last card in first row stays inside the main card.
            let last = card_rect(main, top, cols - 1, cols, cw, ch, gap);
            assert!(
                last.right() <= main.right() - 20.0,
                "overflow at {w}: {last:?}"
            );
            let first = card_rect(main, top, 0, cols, cw, ch, gap);
            assert!(first.x() > main.x() && first.y() > main.y());
            assert!(first.bottom() <= main.bottom(), "row clips player at {w}");
        }
        // Narrow window: right panel drops, grid still fits.
        let main = main_rect(900.0, 700.0);
        assert!(right_rect(900.0, 700.0).is_none());
        let (_, cols, cw, _, gap, _) = card_grid_layout(main, 0.0, 64);
        assert!(
            cols >= 2 && cw > 100.0,
            "narrow cols {cols} cw {cw} gap {gap}"
        );
    }

    #[test]
    fn floating_bar_and_command_pill_geometry() {
        for (w, h) in [(2560.0, 1440.0), (1366.0, 768.0), (1280.0, 800.0)] {
            let bar = player_bar_rect(w, h);
            assert!(bar.x() > 0.0 && bar.right() < w, "bar inset x at {w}");
            assert!(
                bar.bottom() < h && bar.y() > h - now_h(),
                "bar inset y at {w}"
            );
            assert!(play_rect(w, h).y() >= bar.y() && play_rect(w, h).bottom() <= bar.bottom());
            let prog = progress_rect(w, h);
            assert!(
                prog.x() > bar.x() && prog.right() < cluster_x(w),
                "progress vs cluster at {w}"
            );
            assert!(volume_hit_rect(w, h).right() <= bar.right());
            assert!(cc_hit_rect(w, h).y() >= bar.y());
            let sr = search_rect(w);
            assert!(
                sr.right() < theme_seg_rect(w, 0).x(),
                "search vs seg at {w}"
            );
            let main = main_rect(w, h);
            let toolbar = command_toolbar_rect(main, 4);
            let chip = action_chip_rect(main, 0);
            assert!(toolbar.x() < chip.x() && toolbar.right() > action_chip_rect(main, 3).right());
            assert!(
                toolbar.height() > chip.height(),
                "pill group encloses chips"
            );
        }
    }

    #[test]
    fn accent_tokens_meet_contrast_on_surfaces() {
        for kind in [ThemeKind::Light, ThemeKind::Dark, ThemeKind::Glass] {
            let mp = media_palette(kind);
            // Opaque reading surface behind text.
            let content = if mp.content.a == 255 {
                mp.content
            } else {
                mp.content.blend_over(mp.bg_bottom)
            };
            assert!(contrast_ratio(mp.ink, content) >= 7.0, "ink {kind:?}");
            assert!(
                contrast_ratio(mp.muted, content) >= 4.5,
                "muted {kind:?} {}",
                contrast_ratio(mp.muted, content)
            );
            assert!(
                contrast_ratio(mp.teal, content) >= 3.0,
                "teal {kind:?} {}",
                contrast_ratio(mp.teal, content)
            );
            assert!(
                contrast_ratio(mp.on_accent, mp.accent) >= 4.5,
                "on_accent {kind:?}"
            );
            assert!(
                contrast_ratio(mp.accent_ink, content) >= 3.0,
                "accent_ink {kind:?}"
            );
        }
    }

    #[test]
    fn album_and_artist_cards_group_visible_tracks() {
        let mut app = demo_app();
        app.view = View::Albums;
        let visible = app.visible();
        let groups = group_media_cards(View::Albums, &visible);
        assert_eq!(groups.len(), app.album_count);
        assert_eq!(
            groups.iter().map(|g| g.ids.len()).sum::<usize>(),
            visible.len()
        );
        assert!(groups
            .iter()
            .all(|g| g.secs > 0.0 && !g.subtitle.is_empty()));
        app.view = View::Artists;
        let visible = app.visible();
        let artists = group_media_cards(View::Artists, &visible);
        assert_eq!(artists.len(), app.artist_count);
        assert!(artists.iter().all(|g| g.subtitle.contains("album")));
        // Cover gradients are deterministic.
        assert_eq!(
            cover_gradient("Kind of Blue"),
            cover_gradient("Kind of Blue")
        );
    }

    #[test]
    fn settings_accent_density_rows_are_display_only() {
        let mut app = demo_app();
        let rows = app.settings_rows();
        assert_eq!(rows.len(), 14);
        assert_eq!(rows[12].0, "set_accent");
        assert!(rows[12].1.contains("system"), "{}", rows[12].1);
        assert_eq!(rows[13].0, "set_density");
        assert!(rows[13].1.contains("system"), "{}", rows[13].1);
        let before = app.player.settings.playback_speed;
        app.adjust_setting(12, 1);
        app.adjust_setting(13, 1);
        assert_eq!(app.player.settings.playback_speed, before);
        assert!(app.status.contains("system"), "{}", app.status);
    }
}
