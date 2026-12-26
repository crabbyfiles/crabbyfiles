//! Image Viewer dialogs/surfaces: Albums library surface
//! and Library Tools (duplicates/batch/contact sheet)
//! controls and drawing, shared by hits and pointer input.

use super::*;

pub(crate) fn album_card_rect(area: Rect, i: usize) -> Rect {
    let cols = if area.width() > 1000.0 {
        4usize
    } else {
        3usize
    };
    let gap = 14.0;
    let cw = (area.width() - gap * (cols as f32 + 1.0)) / cols as f32;
    let ch = 122.0;
    Rect::new(
        area.x() + gap + (i % cols) as f32 * (cw + gap),
        area.y() + 124.0 + (i / cols) as f32 * (ch + gap),
        cw,
        ch,
    )
}

/// Albums search/filter controls, shared by drawing and input.
/// Wires `library::PhotoQuery` (text, favorites, min rating,
/// tag, sort) plus user-album creation into the GUI.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AlbumCtl {
    Search,
    Favorites,
    Rating,
    Tag,
    Sort,
    Results,
    NewAlbum,
    Clear,
}

pub(crate) fn album_controls(app: &App, area: Rect) -> Vec<(Rect, AlbumCtl, String, bool)> {
    let y = area.y() + 78.0;
    let h = 36.0;
    let mut x = area.x() + 20.0;
    let mut out = Vec::new();
    let mut push = |out: &mut Vec<(Rect, AlbumCtl, String, bool)>,
                    w: f32,
                    ctl: AlbumCtl,
                    label: String,
                    active: bool| {
        out.push((Rect::new(x, y, w, h), ctl, label, active));
        x += w + 8.0;
    };
    push(
        &mut out,
        292.0,
        AlbumCtl::Search,
        String::new(),
        app.search_focus,
    );
    push(
        &mut out,
        104.0,
        AlbumCtl::Favorites,
        "Favorites".into(),
        app.fav_only,
    );
    push(
        &mut out,
        96.0,
        AlbumCtl::Rating,
        if app.min_rating == 0 {
            "Any rating".into()
        } else {
            format!("{}+ stars", app.min_rating)
        },
        app.min_rating > 0,
    );
    push(
        &mut out,
        128.0,
        AlbumCtl::Tag,
        match &app.tag_filter {
            Some(tag) => format!("#{tag}"),
            None => "All tags".into(),
        },
        app.tag_filter.is_some(),
    );
    push(
        &mut out,
        118.0,
        AlbumCtl::Sort,
        format!("Sort: {}", App::sort_label(app.sort)),
        false,
    );
    push(
        &mut out,
        122.0,
        AlbumCtl::Results,
        format!(
            "{} ({})",
            strings(app.locale).results,
            app.search_results().len()
        ),
        app.query_active(),
    );
    push(
        &mut out,
        104.0,
        AlbumCtl::NewAlbum,
        strings(app.locale).new_album.into(),
        false,
    );
    push(
        &mut out,
        92.0,
        AlbumCtl::Clear,
        strings(app.locale).clear_filters.into(),
        false,
    );
    out
}

pub(crate) fn album_control_click(app: &mut App, ctl: AlbumCtl) {
    match ctl {
        AlbumCtl::Search => {
            app.search_focus = true;
            app.tag_focus = false;
        }
        AlbumCtl::Favorites => {
            app.fav_only = !app.fav_only;
            app.status = if app.fav_only {
                "Showing favorites only".into()
            } else {
                "Showing all photos".into()
            };
        }
        AlbumCtl::Rating => {
            app.min_rating = (app.min_rating + 1) % 6;
            app.status = if app.min_rating == 0 {
                "Any rating".into()
            } else {
                format!("{}+ stars only", app.min_rating)
            };
        }
        AlbumCtl::Tag => {
            let tags: Vec<String> = app.library.tags().into_iter().map(|(t, _)| t).collect();
            app.tag_filter = match &app.tag_filter {
                None => tags.first().cloned(),
                Some(current) => {
                    let pos = tags.iter().position(|t| t == current);
                    match pos {
                        Some(i) if i + 1 < tags.len() => Some(tags[i + 1].clone()),
                        _ => None,
                    }
                }
            };
            app.status = match &app.tag_filter {
                Some(tag) => format!("Tag filter: #{tag}"),
                None => "All tags".into(),
            };
        }
        AlbumCtl::Sort => {
            app.cycle_sort();
            app.persist_prefs();
        }
        AlbumCtl::Results => app.open_search_results(),
        AlbumCtl::NewAlbum => app.new_album(),
        AlbumCtl::Clear => {
            app.search_text.clear();
            app.fav_only = false;
            app.min_rating = 0;
            app.tag_filter = None;
            app.status = "Search and filters cleared".into();
        }
    }
}

// ---------- library tools surface (Leap-3) ----------

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolsCtl {
    Scan,
    Scope,
    Format,
    Size,
    Cols,
    Batch,
    Contact,
    Dismiss,
}

pub(crate) fn tools_controls(app: &App, area: Rect) -> Vec<(Rect, ToolsCtl, String, bool)> {
    let t = strings(app.locale);
    let y = area.y() + 78.0;
    let h = 36.0;
    let mut x = area.x() + 20.0;
    let mut out = Vec::new();
    let mut push = |out: &mut Vec<(Rect, ToolsCtl, String, bool)>,
                    w: f32,
                    ctl: ToolsCtl,
                    label: String,
                    active: bool| {
        out.push((Rect::new(x, y, w, h), ctl, label, active));
        x += w + 8.0;
    };
    push(
        &mut out,
        168.0,
        ToolsCtl::Scan,
        t.scan_duplicates.into(),
        false,
    );
    push(
        &mut out,
        150.0,
        ToolsCtl::Scope,
        format!("Scope: {}", app.batch_scope.label()),
        app.batch_scope != BatchScope::All,
    );
    push(
        &mut out,
        104.0,
        ToolsCtl::Format,
        format!("Format: {}", app.export_format.extension().to_uppercase()),
        false,
    );
    push(
        &mut out,
        118.0,
        ToolsCtl::Size,
        if app.export_max_dim == 0 {
            "Size: full".into()
        } else {
            format!("Size: {}px", app.export_max_dim)
        },
        false,
    );
    push(
        &mut out,
        104.0,
        ToolsCtl::Cols,
        format!("Sheet: {} col", app.contact_cols),
        false,
    );
    push(
        &mut out,
        132.0,
        ToolsCtl::Batch,
        t.batch_export.into(),
        true,
    );
    push(
        &mut out,
        132.0,
        ToolsCtl::Contact,
        t.contact_sheet.into(),
        false,
    );
    push(
        &mut out,
        140.0,
        ToolsCtl::Dismiss,
        t.dismiss_group.into(),
        false,
    );
    out
}

pub(crate) fn tools_control_click(app: &mut App, ctl: ToolsCtl) {
    match ctl {
        ToolsCtl::Scan => app.scan_duplicates(),
        ToolsCtl::Scope => {
            app.batch_scope = app.batch_scope.next();
            app.persist_prefs();
            app.status = format!("Batch scope: {}", app.batch_scope.label());
        }
        ToolsCtl::Format => {
            app.export_format = app.export_format.next();
            app.persist_prefs();
            app.status = format!(
                "Export format {}",
                app.export_format.extension().to_uppercase()
            );
        }
        ToolsCtl::Size => {
            app.export_max_dim = match app.export_max_dim {
                0 => 1024,
                1024 => 2048,
                2048 => 4096,
                _ => 0,
            };
            app.persist_prefs();
            app.status = if app.export_max_dim == 0 {
                "Export at full size".into()
            } else {
                format!("Export capped at {}px long edge", app.export_max_dim)
            };
        }
        ToolsCtl::Cols => {
            app.contact_cols = if app.contact_cols >= 8 {
                2
            } else {
                app.contact_cols + 1
            };
            app.persist_prefs();
            app.status = format!("Contact sheet: {} columns", app.contact_cols);
        }
        ToolsCtl::Batch => app.run_batch_export(),
        ToolsCtl::Contact => app.run_contact_sheet(),
        ToolsCtl::Dismiss => app.dismiss_selected_group(),
    }
}

/// Duplicate-group card rects, scrolled so the selected group
/// is visible. Shared by drawing, hits and clicks.
pub(crate) fn tools_group_rects(app: &App, area: Rect) -> Vec<(usize, Rect)> {
    let Some(scan) = &app.dup_scan else {
        return Vec::new();
    };
    let heights: Vec<f32> = scan
        .groups
        .iter()
        .map(|g| 44.0 + g.members.len() as f32 * 24.0)
        .collect();
    let top = area.y() + 132.0;
    let avail = (area.bottom() - top - 12.0).max(60.0);
    let mut scroll = 0.0f32;
    let selected_top: f32 = heights
        .iter()
        .take(app.dup_selected)
        .map(|h| h + 12.0)
        .sum();
    if selected_top + heights.get(app.dup_selected).copied().unwrap_or(0.0) > avail {
        scroll = selected_top + heights.get(app.dup_selected).copied().unwrap_or(0.0) - avail;
    }
    let mut y = top - scroll;
    let mut out = Vec::new();
    for (i, hgt) in heights.iter().enumerate() {
        out.push((i, Rect::new(area.x() + 20.0, y, area.width() - 40.0, *hgt)));
        y += hgt + 12.0;
    }
    out
}

pub(crate) fn draw_tools(
    app: &mut App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    ip: &ImagePalette,
) {
    let t = strings(app.locale);
    let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
    let mut p = Painter::new(fb);
    p.set_scale(scale);
    // Cream/navy canvas surround; group cards opaque.
    p.rounded_rect_gradient(area, 0.0, ip.bg_top, ip.bg_bottom);
    p.fill_rect(
        Rect::new(20.0, area.y() + 14.0, 36.0, 3.0),
        ip.design.accent_mark,
    );
    text.draw(&mut p, t.tools, 20.0, area.y() + 44.0, 26.0, ip.ink);
    let sub = match &app.dup_scan {
        Some(scan) => format!(
            "{} · {} group(s) · {} reclaimable · {} photo(s) scanned{} · D closes, arrows choose group, Enter opens keeper, N dismisses",
            t.duplicates,
            scan.groups.len(),
            human_bytes(scan.reclaimable_bytes()),
            scan.facts.len(),
            if scan.failures.is_empty() {
                String::new()
            } else {
                format!(" · {} unreadable", scan.failures.len())
            }
        ),
        None => format!("{} · not scanned yet", t.duplicates),
    };
    let sub = text.fit(&sub, 13.0, area.width() - 40.0);
    text.draw(&mut p, &sub, 20.0, area.y() + 64.0, 13.0, ip.muted);
    for (i, (r, _ctl, label, active)) in tools_controls(app, area).into_iter().enumerate() {
        pill_button(
            &mut p,
            text,
            ip,
            r,
            &label,
            active,
            true,
            app.hover_fades.fade((3, i), r.contains(app.hover)),
            12.5,
        );
    }
    let Some(scan) = &app.dup_scan else {
        return;
    };
    if scan.groups.is_empty() {
        text.draw(
            &mut p,
            "No duplicates found. Batch export and contact sheets still work from the controls above.",
            20.0,
            area.y() + 156.0,
            14.0,
            ip.muted,
        );
        return;
    }
    for (gi, r) in tools_group_rects(app, area) {
        if r.bottom() < area.y() + 124.0 || r.y() > area.bottom() {
            continue;
        }
        let group = &scan.groups[gi];
        p.shadow(
            r,
            ip.design.radius_card,
            Point::new(0.0, 3.0),
            10.0,
            ip.design.shadow,
        );
        p.rounded_rect(r, ip.design.radius_card, ip.card);
        p.border(
            r,
            ip.design.radius_card,
            if gi == app.dup_selected { 2.0 } else { 1.0 },
            if gi == app.dup_selected {
                ip.accent
            } else {
                ip.line
            },
        );
        let keeper_name = app
            .items
            .get(group.keeper)
            .map(|i| i.name.clone())
            .unwrap_or_default();
        let head = format!(
            "Group {} · {} · {} photos · {} reclaimable · {}: {}",
            gi + 1,
            group.kind.label(),
            group.members.len(),
            human_bytes(group.reclaimable_bytes),
            t.keeper,
            keeper_name
        );
        let head = text.fit(&head, 14.5, r.width() - 24.0);
        text.draw(&mut p, &head, r.x() + 14.0, r.y() + 26.0, 14.5, ip.ink);
        for (mi, &member) in group.members.iter().enumerate() {
            let y = r.y() + 44.0 + mi as f32 * 24.0 + 16.0;
            let name = app
                .items
                .get(member)
                .map(|i| i.name.clone())
                .unwrap_or_default();
            let facts = scan.facts.iter().find(|f| f.index == member);
            let detail = facts
                .map(|f| {
                    format!(
                        "{}x{} · {} · sharpness {:.0}%",
                        f.width,
                        f.height,
                        human_bytes(f.bytes),
                        f.sharpness * 100.0
                    )
                })
                .unwrap_or_default();
            if member == group.keeper {
                let pill = Rect::new(r.x() + 14.0, y - 13.0, 62.0, 18.0);
                p.rounded_rect(pill, 9.0, ip.accent);
                centered_label(text, &mut p, t.keeper, pill, 10.5, ip.on_accent);
            }
            let line = text.fit(&format!("{name}   {detail}"), 13.0, r.width() - 110.0);
            text.draw(&mut p, &line, r.x() + 88.0, y, 13.0, ip.muted);
        }
    }
}

/// The 10 vertices of a 5-point star (alternating outer/inner
/// radius, first point up). Split out for testing: the loop
/// once ran 0..12 over a TAU/10 step, drawing two extra
/// vertices past a full turn and distorting every star
/// (Leap-2 review regression).

pub(crate) fn draw_albums(
    app: &mut App,
    text: &Text,
    fb: &mut Framebuffer,
    w: f32,
    h: f32,
    scale: f32,
    ip: &ImagePalette,
) {
    let area = Rect::new(0.0, top_h(), w - right_w(app), h - top_h() - status_h());
    let albums = app.library.albums();
    {
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        p.rounded_rect_gradient(area, 0.0, ip.bg_top, ip.bg_bottom);
        p.fill_rect(
            Rect::new(20.0, area.y() + 14.0, 36.0, 3.0),
            ip.design.accent_mark,
        );
        text.draw(
            &mut p,
            strings(app.locale).albums,
            20.0,
            area.y() + 44.0,
            26.0,
            ip.ink,
        );
        let (count, bytes, favorites) = app.library.totals();
        let mut sub = format!(
            "{count} photos · {} · {favorites} favorites · {} albums",
            human_bytes(bytes),
            albums.len()
        );
        if app.query_active() {
            sub.push_str(&format!(
                " · {} match the search/filter",
                app.search_results().len()
            ));
        }
        if app.library_path.is_none() {
            sub.push_str(" · demo curation is in-memory");
        }
        text.draw(&mut p, &sub, 20.0, area.y() + 64.0, 13.0, ip.muted);
        // Search / filter control bar.
        for (i, (r, ctl, label, active)) in album_controls(app, area).into_iter().enumerate() {
            if ctl == AlbumCtl::Search {
                p.rounded_rect(r, ip.design.radius_control, ip.field);
                p.border(
                    r,
                    ip.design.radius_control,
                    if app.search_focus { 1.8 } else { 1.0 },
                    if app.search_focus { ip.accent } else { ip.line },
                );
                let shown = if app.search_text.is_empty() {
                    strings(app.locale).search_photos.to_string()
                } else {
                    app.search_text.clone()
                };
                let shown = text.fit(&shown, 13.0, r.width() - 28.0);
                text.draw(
                    &mut p,
                    &shown,
                    r.x() + 12.0,
                    r.center().y + 4.5,
                    13.0,
                    if app.search_text.is_empty() {
                        ip.faint
                    } else {
                        ip.ink
                    },
                );
                if app.search_focus {
                    let cx = r.x() + 14.0 + text.width(&shown, 13.0);
                    p.line(
                        Point::new(cx, r.y() + 9.0),
                        Point::new(cx, r.bottom() - 9.0),
                        1.6,
                        ip.accent,
                    );
                }
            } else {
                pill_button(
                    &mut p,
                    text,
                    ip,
                    r,
                    &label,
                    active,
                    true,
                    app.hover_fades.fade((2, i), r.contains(app.hover)),
                    12.5,
                );
            }
        }
    }
    // Warm cover thumbs first (mutable cache), then paint
    // borrowed: no per-draw clone of the index, album names or
    // cover images.
    let mut cards: Vec<(Rect, usize, Option<usize>)> = Vec::new();
    for (i, album) in albums.iter().enumerate() {
        let r = album_card_rect(area, i);
        if r.y() > area.bottom() {
            continue;
        }
        let cover_idx = album
            .cover()
            .and_then(|id| app.lib_index_of.get((id - 1) as usize).copied());
        if let Some(idx) = cover_idx {
            let _ = app.thumb(idx);
        }
        cards.push((r, i, cover_idx));
    }
    for (r, album_i, cover_idx) in cards {
        let album = &albums[album_i];
        let (name, count, kind) = (&album.name, album.count_label(), album.kind);
        let cover = cover_idx.and_then(|idx| app.thumbs.get(&idx).and_then(|t| t.as_ref()));
        let img_rect = Rect::new(r.x(), r.y(), r.width(), r.height() - 52.0);
        {
            let mut p = Painter::new(fb);
            p.set_scale(scale);
            p.shadow(
                r,
                ip.design.radius_card,
                Point::new(0.0, 3.0),
                10.0,
                ip.design.shadow,
            );
            p.rounded_rect(r, ip.design.radius_card, ip.card);
            p.border(r, ip.design.radius_card, 1.0, ip.line);
            p.rounded_rect(img_rect, ip.design.radius_card, ip.thumb_bg);
        }
        if let Some(img) = cover {
            blit_fit(fb, img, img_rect.inset(3.0, 3.0, 3.0, 3.0), scale, true);
        }
        let mut p = Painter::new(fb);
        p.set_scale(scale);
        if r.contains(app.hover) {
            p.border(r, ip.design.radius_card, 2.0, ip.accent);
        }
        let kind_label = match kind {
            AlbumKind::AllPhotos => "LIBRARY",
            AlbumKind::Favorites => "FAVORITES",
            AlbumKind::TopRated => "TOP RATED",
            AlbumKind::Folder => "FOLDER",
            AlbumKind::Month => "MONTH",
            AlbumKind::User => "ALBUM",
        };
        let pill_w = text.width(kind_label, 10.0) + 16.0;
        let pill = Rect::new(r.x() + 10.0, r.y() + 10.0, pill_w, 20.0);
        p.rounded_rect(pill, 10.0, ip.accent);
        centered_label(text, &mut p, kind_label, pill, 10.0, ip.on_accent);
        let name = text.fit(name, 15.0, r.width() - 20.0);
        text.draw(&mut p, &name, r.x() + 12.0, r.bottom() - 30.0, 15.0, ip.ink);
        text.draw(
            &mut p,
            &count,
            r.x() + 12.0,
            r.bottom() - 11.0,
            12.0,
            ip.muted,
        );
    }
}
