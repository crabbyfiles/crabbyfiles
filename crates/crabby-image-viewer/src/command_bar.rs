//! Image Viewer command bar: floating command-pill toolbar
//! geometry (groups, buttons, theme segments) shared by
//! drawing, the hit registry and pointer input. Hit ids and
//! Tab order are unchanged by the extraction.

use super::*;

/// Toolbar scale factor: buttons grow sub-linearly with
/// display scale so their (fully scaled) labels keep fitting,
/// capped at 1.15 — uncapped growth overflowed 1280 at 150%.
/// Past the cap the title ellipsises/drops instead (see
/// `draw_toolbar`) and labels shrink sub-linearly.
pub(crate) fn toolbar_factor(scale: f32) -> f32 {
    grown(1.0, scale, 0.6).min(1.15)
}

/// Command-pill toolbar geometry: one source for draw, hits,
/// click and tests. Groups: Gallery/Albums/Tools/Edit ·
/// Prev/Next · Zoom-/label/Zoom+/Fit/1:1 · Rotate/Info/Play ·
/// Light/Dark/Glass segmented (44px segments, English labels
/// per Media/PDF precedent). Pure in (w, scale, band_h) so
/// geometry tests exercise the real layout at any scale.
pub(crate) fn toolbar_geometry(
    w: f32,
    scale: f32,
    band_h: f32,
) -> (Vec<(Rect, Action)>, Vec<Rect>) {
    // (action, width at 100%, group index)
    let defs: [(Action, f32, usize); 17] = [
        (Action::Gallery, 76.0, 0),
        (Action::Albums, 66.0, 0),
        (Action::Tools, 58.0, 0),
        (Action::Edit, 60.0, 0),
        (Action::Prev, 36.0, 1),
        (Action::Next, 36.0, 1),
        (Action::ZoomOut, 36.0, 2),
        (Action::ZoomLabel, 52.0, 2),
        (Action::ZoomIn, 36.0, 2),
        (Action::Fit, 56.0, 2),
        (Action::Actual, 44.0, 2),
        (Action::Rotate, 64.0, 3),
        (Action::Info, 52.0, 3),
        (Action::Slideshow, 56.0, 3),
        (Action::SetTheme(ThemeKind::Light), 44.0, 4),
        (Action::SetTheme(ThemeKind::Dark), 44.0, 4),
        (Action::SetTheme(ThemeKind::Glass), 44.0, 4),
    ];
    let f = toolbar_factor(scale);
    let pad = 3.0 * f; // pill-track padding around each group
    let gap = 4.0 * f; // between buttons in a group
    let group_gap = 8.0 * f; // between group tracks
                             // Segments sit flush inside their track (segmented look).
    let gap_after = |i: usize| -> f32 {
        if i + 1 >= defs.len() {
            0.0
        } else if defs[i].2 != defs[i + 1].2 {
            pad + group_gap + pad
        } else if defs[i].2 == 4 {
            0.0
        } else {
            gap
        }
    };
    let total: f32 = pad
        + defs
            .iter()
            .enumerate()
            .map(|(i, d)| d.1 * f + gap_after(i))
            .sum::<f32>()
        + pad;
    let bh = (band_h * 0.63).clamp(34.0, 54.0);
    let by = (band_h - bh) / 2.0;
    let mut x = w - total - 12.0 + pad;
    let mut buttons = Vec::with_capacity(defs.len());
    let mut groups: Vec<Rect> = Vec::new();
    for (i, (action, bw, group)) in defs.into_iter().enumerate() {
        let r = Rect::new(x, by, bw * f, bh);
        if groups.len() == group {
            groups.push(Rect::new(
                r.x() - pad,
                by - pad,
                r.width() + pad * 2.0,
                bh + pad * 2.0,
            ));
        } else {
            let g = &mut groups[group];
            *g = Rect::new(g.x(), g.y(), r.right() + pad - g.x(), g.height());
        }
        x += bw * f + gap_after(i);
        buttons.push((r, action));
    }
    (buttons, groups)
}

pub(crate) fn toolbar(app: &App, w: f32) -> Vec<(Rect, Action, String)> {
    let zoom = if app.image.is_some() {
        format!("{}%", (app.transform.scale * 100.0).round() as i64)
    } else {
        "--".into()
    };
    let t = strings(app.locale);
    let label = |action: Action| -> String {
        match action {
            Action::Gallery => t.gallery.into(),
            Action::Albums => t.albums.into(),
            Action::Tools => t.tools.into(),
            Action::Edit => t.edit.into(),
            Action::Prev => "‹".into(),
            Action::Next => "›".into(),
            Action::ZoomOut => "-".into(),
            Action::ZoomLabel => zoom.clone(),
            Action::ZoomIn => "+".into(),
            Action::Fit => t.fit.into(),
            Action::Actual => "1:1".into(),
            Action::Rotate => t.rotate.into(),
            Action::Info => t.info.into(),
            Action::Slideshow => {
                if app.slideshow && !app.slide_paused {
                    t.pause.into()
                } else if app.slideshow {
                    t.resume.into()
                } else {
                    t.play.into()
                }
            }
            Action::Theme => t.theme.into(),
            // English segment labels (Media/PDF precedent);
            // the a11y group label stays localized.
            Action::SetTheme(ThemeKind::Light) => "Light".into(),
            Action::SetTheme(ThemeKind::Dark) => "Dark".into(),
            Action::SetTheme(ThemeKind::Glass) => "Glass".into(),
        }
    };
    toolbar_geometry(w, ui_scale(), top_h())
        .0
        .into_iter()
        .map(|(r, action)| (r, action, label(action)))
        .collect()
}

/// Command-pill group tracks behind the toolbar buttons
/// (last track is the theme segmented control).
pub(crate) fn toolbar_groups(w: f32) -> Vec<Rect> {
    toolbar_geometry(w, ui_scale(), top_h()).1
}

pub(crate) fn action_id(action: Action) -> &'static str {
    match action {
        Action::Gallery => "action:gallery",
        Action::Albums => "action:albums",
        Action::Tools => "action:tools",
        Action::Edit => "action:edit",
        Action::Prev => "action:prev",
        Action::Next => "action:next",
        Action::ZoomOut => "action:zoom-out",
        Action::ZoomLabel => "action:zoom-label",
        Action::ZoomIn => "action:zoom-in",
        Action::Fit => "action:fit",
        Action::Actual => "action:actual",
        Action::Rotate => "action:rotate",
        Action::Info => "action:info",
        Action::Slideshow => "action:slideshow",
        Action::Theme => "action:theme",
        Action::SetTheme(ThemeKind::Light) => "action:theme-light",
        Action::SetTheme(ThemeKind::Dark) => "action:theme-dark",
        Action::SetTheme(ThemeKind::Glass) => "action:theme-glass",
    }
}
