//! Paint app chrome: title bar, status bar and the shared
//! small controls every region draws with. Suite components
//! come from `suite` (crabby-suite-ui); this module is Paint's
//! own chrome layer over the design tokens in `theme`.

use super::*;

/// Compact button for dense grids: suite::button fits labels
/// inside 16px-per-side padding, which truncates short labels in
/// narrow cells ("Add" -> "..."). This draws the same visual
/// language with the label centred at full width.
pub(crate) fn small_button(
    text: &Text,
    p: &mut Painter,
    r: Rect,
    label: &str,
    style: Btn,
    pal: &Pal,
    hover: bool,
) {
    let (fill, ink) = match style {
        Btn::Accent => (CRAB, Color::WHITE),
        Btn::Selected => (pal.card_sel, pal.ink),
        Btn::Disabled => (pal.key.with_alpha(110), pal.faint),
        Btn::Ghost => (if hover { pal.chip } else { Color::TRANSPARENT }, pal.muted),
        _ => (if hover { pal.card_sel } else { pal.key }, pal.ink),
    };
    if style != Btn::Ghost || hover {
        p.rounded_rect(r, 8.0, fill);
        p.border(r, 8.0, 1.0, pal.border);
    }
    // Shrink long (translated) labels to fit the cell
    // instead of truncating/overflowing it; 8pt floor
    // keeps dense-grid abbreviations legible.
    let label_w = text.width(label, 11.5);
    let size = if label_w > r.width() - 4.0 {
        (11.5 * (r.width() - 4.0) / label_w).clamp(8.0, 10.0)
    } else {
        11.5
    };
    text.draw_center(
        p,
        label,
        r.x() + r.width() / 2.0,
        r.y() + r.height() / 2.0 + 4.0,
        size,
        ink,
        style == Btn::Accent,
    );
}
