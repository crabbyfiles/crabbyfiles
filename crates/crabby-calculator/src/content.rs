//! Calculator content regions: display, keypad (standard +
//! scientific), units, programmer, graphing and date/stats
//! tabs. Every surface draws from the design tokens via
//! `DrawCtx`; reading surfaces are opaque clipped cards in
//! every theme (Glass rule), operator keys carry the teal
//! secondary family, and the equals/primary action carries
//! the accent. Hit ids, groups and accessible names are
//! unchanged from the pre-overhaul draw.

use super::*;
use crate::chrome::{begin_surface_card, draw_field, end_surface_card};

/// Spoken name for a keypad key id: symbols and abbreviations
/// are announced as words ("Divide", "Memory recall"), never
/// as raw ids.
fn key_label(id: &str, angle_label: &str, lang: Lang) -> String {
    match id {
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" => id.to_string(),
        "dot" => lang.tr("key.decimal").into(),
        "add" => lang.tr("key.add").into(),
        "sub" => lang.tr("key.subtract").into(),
        "mul" => lang.tr("key.multiply").into(),
        "div" => lang.tr("key.divide").into(),
        "mod" => "Modulo".into(),
        "pow" => "Power".into(),
        "lp" => lang.tr("key.open_paren").into(),
        "rp" => lang.tr("key.close_paren").into(),
        "pct" => lang.tr("key.percent").into(),
        "fact" => lang.tr("key.factorial").into(),
        "neg" => lang.tr("key.negate").into(),
        "recip" => lang.tr("key.reciprocal").into(),
        "sq" => lang.tr("key.square").into(),
        "eq" => lang.tr("key.equals").into(),
        "clear" => lang.tr("key.clear").into(),
        "ce" => lang.tr("key.clear_entry").into(),
        "back" => lang.tr("key.backspace").into(),
        "mc" => lang.tr("key.memory_clear").into(),
        "mr" => lang.tr("key.memory_recall").into(),
        "madd" => lang.tr("key.memory_add").into(),
        "msub" => lang.tr("key.memory_subtract").into(),
        "ms" => lang.tr("key.memory_store").into(),
        "angle" => format!(
            "Angle mode {}",
            if angle_label == "RAD" {
                lang.tr("angle.radians")
            } else {
                lang.tr("angle.degrees")
            }
        ),
        "pi" => "Pi".into(),
        "e" => "Euler's number".into(),
        "phi" => "Golden ratio".into(),
        "sin" => "Sine".into(),
        "cos" => "Cosine".into(),
        "tan" => "Tangent".into(),
        "asin" => "Inverse sine".into(),
        "acos" => "Inverse cosine".into(),
        "atan" => "Inverse tangent".into(),
        "sinh" => "Hyperbolic sine".into(),
        "cosh" => "Hyperbolic cosine".into(),
        "tanh" => "Hyperbolic tangent".into(),
        "ln" => "Natural logarithm".into(),
        "log" => "Logarithm base 10".into(),
        "log2" => "Logarithm base 2".into(),
        "sqrt" => "Square root".into(),
        "cbrt" => "Cube root".into(),
        "abs" => "Absolute value".into(),
        "exp" => "Exponential".into(),
        "floor" => "Floor".into(),
        "ceil" => "Ceiling".into(),
        "round" => "Round".into(),
        "gamma" => "Gamma function".into(),
        "mfn-min" => "Minimum of arguments".into(),
        "mfn-max" => "Maximum of arguments".into(),
        "mfn-gcd" => "Greatest common divisor of arguments".into(),
        "mfn-lcm" => "Least common multiple of arguments".into(),
        "mfn-hypot" => "Hypotenuse of arguments".into(),
        "mfn-ncr" => "Combinations, n choose r".into(),
        "mfn-npr" => "Permutations of n taken r at a time".into(),
        "mfn-atan2" => "Arctangent of y over x, two arguments".into(),
        "mfn-logb" => "Logarithm with chosen base, two arguments".into(),
        "mfn-nthroot" => "Nth root, two arguments".into(),
        "mfn-pow" => "Power, base and exponent arguments".into(),
        "comma" => "Argument separator".into(),
        other => other.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_display(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    ctx: &DrawCtx,
) -> f32 {
    let pal = &ctx.pal;
    let r = Rect::new(x, y, w, 108.0);
    // Display paper stays opaque in Glass, contents clipped
    // to the card radius.
    begin_surface_card(p, r, ctx);
    // Expression line (right aligned, fitted).
    let expr = app.calc.pretty_expression();
    let expr = text.fit(&expr, 16.0, w - 36.0);
    text.draw_right(p, &expr, x + w - 18.0, y + 34.0, 16.0, pal.muted, false);
    // Result, sized down when long.
    let display = app.calc.display();
    let mut size = 44.0;
    // Leave room for the Copy button at lower left; long
    // error text shrinks and fits instead of overlapping it.
    while size > 16.0 && text.width(&display, size) > w - 140.0 {
        size -= 2.0;
    }
    let display = text.fit(&display, size, w - 140.0);
    let ink = if app.calc.error().is_some() {
        pal.danger
    } else {
        pal.ink
    };
    text.draw_right(p, &display, x + w - 18.0, y + 88.0, size, ink, true);
    // Angle + memory indicators, copy button.
    let mut cx = x + 14.0;
    cx += suite::chip(text, p, app.calc.angle.label(), cx, y + 12.0, pal) + 8.0;
    if let Some(m) = app.calc.memory() {
        let label = format!("M = {}", format_number(m));
        cx += suite::chip(text, p, &label, cx, y + 12.0, pal) + 8.0;
    }
    let _ = cx;
    // The display itself is the expression text field for AT
    // (registered before Copy so Copy stays topmost).
    let mut expression_name = format!(
        "Expression {}, result {}, angle mode {}",
        app.calc.pretty_expression(),
        app.calc.display(),
        app.calc.angle.label()
    );
    if let Some(m) = app.calc.memory() {
        expression_name.push_str(&format!(", memory {}", format_number(m)));
    }
    app.hits.push_semantic(
        r,
        "expression",
        HitMeta::button(expression_name).role(ui::Role::TextField),
    );
    let copy_r = Rect::new(x + 14.0, y + 72.0, 76.0, 26.0);
    suite::button(
        text,
        p,
        copy_r,
        "Copy",
        Btn::Ghost,
        pal,
        copy_r.contains(app.hover),
        12.5,
    );
    app.hits.push_semantic(
        copy_r,
        "copy-result",
        HitMeta::button("Copy result")
            .access_key('c')
            .shortcut("Ctrl+C"),
    );
    end_surface_card(p, r, ctx);
    108.0
}

type KeyDef = (&'static str, &'static str, Btn);

const STD_KEYS: [[KeyDef; 4]; 6] = [
    [
        ("%", "pct", Btn::Normal),
        ("CE", "ce", Btn::Normal),
        ("C", "clear", Btn::Danger),
        ("Del", "back", Btn::Normal),
    ],
    [
        ("1/x", "recip", Btn::Normal),
        ("x²", "sq", Btn::Normal),
        ("sqrt", "sqrt", Btn::Normal),
        ("÷", "div", Btn::Op),
    ],
    [
        ("7", "7", Btn::Normal),
        ("8", "8", Btn::Normal),
        ("9", "9", Btn::Normal),
        ("×", "mul", Btn::Op),
    ],
    [
        ("4", "4", Btn::Normal),
        ("5", "5", Btn::Normal),
        ("6", "6", Btn::Normal),
        ("-", "sub", Btn::Op),
    ],
    [
        ("1", "1", Btn::Normal),
        ("2", "2", Btn::Normal),
        ("3", "3", Btn::Normal),
        ("+", "add", Btn::Op),
    ],
    [
        ("±", "neg", Btn::Normal),
        ("0", "0", Btn::Normal),
        (".", "dot", Btn::Normal),
        ("=", "eq", Btn::Accent),
    ],
];

const SCI_KEYS: [[KeyDef; 4]; 6] = [
    [
        ("sin", "sin", Btn::Op),
        ("cos", "cos", Btn::Op),
        ("tan", "tan", Btn::Op),
        ("DEG", "angle", Btn::Selected),
    ],
    [
        ("asin", "asin", Btn::Op),
        ("acos", "acos", Btn::Op),
        ("atan", "atan", Btn::Op),
        ("π", "pi", Btn::Op),
    ],
    [
        ("ln", "ln", Btn::Op),
        ("log", "log", Btn::Op),
        ("log2", "log2", Btn::Op),
        ("e", "e", Btn::Op),
    ],
    [
        ("x^y", "pow", Btn::Op),
        ("n!", "fact", Btn::Op),
        ("|x|", "abs", Btn::Op),
        ("exp", "exp", Btn::Op),
    ],
    [
        ("(", "lp", Btn::Op),
        (")", "rp", Btn::Op),
        ("mod", "mod", Btn::Op),
        ("cbrt", "cbrt", Btn::Op),
    ],
    [
        ("sinh", "sinh", Btn::Op),
        ("cosh", "cosh", Btn::Op),
        ("tanh", "tanh", Btn::Op),
        ("floor", "floor", Btn::Op),
    ],
];

/// Multi-argument function strip on the Scientific tab: the
/// round-9 functions were keyboard/paste only because the
/// scientific grid is full, so they get their own row plus the
/// argument-separator comma (disabled outside such a call).
pub(crate) const MULTI_KEYS: [(&str, &str); 12] = [
    ("min", "mfn-min"),
    ("max", "mfn-max"),
    ("gcd", "mfn-gcd"),
    ("lcm", "mfn-lcm"),
    ("hypot", "mfn-hypot"),
    ("ncr", "mfn-ncr"),
    ("npr", "mfn-npr"),
    ("atan2", "mfn-atan2"),
    ("logb", "mfn-logb"),
    ("nthroot", "mfn-nthroot"),
    ("pow", "mfn-pow"),
    (",", "comma"),
];

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_keypad_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
    scientific: bool,
) {
    let pal = &ctx.pal;
    let mut cy = y + draw_display(app, text, p, x, y, w, ctx) + 10.0;
    // Memory row.
    let mem: [(&str, &str); 5] = [
        ("MC", "mc"),
        ("MR", "mr"),
        ("M+", "madd"),
        ("M-", "msub"),
        ("MS", "ms"),
    ];
    let mem_w = 64.0;
    for (i, (label, id)) in mem.iter().enumerate() {
        let r = Rect::new(x + i as f32 * (mem_w + 6.0), cy, mem_w, 30.0);
        let disabled = matches!(*id, "mc" | "mr") && app.calc.memory().is_none();
        suite::button(
            text,
            p,
            r,
            label,
            if disabled { Btn::Disabled } else { Btn::Ghost },
            pal,
            r.contains(app.hover),
            13.0,
        );
        app.hits.push_semantic(
            r,
            format!("key:{id}"),
            HitMeta::button(key_label(id, app.calc.angle.label(), app.lang))
                .group("Memory")
                .disabled(disabled),
        );
    }
    let note = if scientific {
        "Multi-arg row: current value becomes the first argument"
    } else {
        "Scientific tab adds trig, logs and constants"
    };
    text.draw_right(p, note, x + w, cy + 20.0, 12.0, pal.faint, false);
    cy += 40.0;

    if scientific {
        let gap = 6.0;
        let strip_w = (w - gap * (MULTI_KEYS.len() as f32 - 1.0)) / MULTI_KEYS.len() as f32;
        for (i, (label, id)) in MULTI_KEYS.iter().enumerate() {
            let r = Rect::new(x + i as f32 * (strip_w + gap), cy, strip_w, 34.0);
            let disabled = *id == "comma" && !app.calc.comma_available();
            suite::button(
                text,
                p,
                r,
                label,
                if disabled { Btn::Disabled } else { Btn::Op },
                pal,
                r.contains(app.hover),
                // "nthroot" must not ellipsize in a 1/12 strip cell.
                if label.len() > 5 { 11.0 } else { 13.0 },
            );
            app.hits.push_semantic(
                r,
                format!("key:{id}"),
                HitMeta::button(key_label(id, app.calc.angle.label(), app.lang))
                    .group("Multi-argument functions")
                    .disabled(disabled),
            );
        }
        cy += 42.0;
    }

    let pad_h = (y + h - cy).max(180.0);
    let cols = if scientific { 8 } else { 4 };
    let gap = 8.0;
    let key_w = (w - gap * (cols as f32 - 1.0)) / cols as f32;
    let key_h = (pad_h - gap * 5.0) / 6.0;
    for row in 0..6 {
        for col in 0..cols {
            let (label, id, style) = if scientific && col < 4 {
                SCI_KEYS[row][col]
            } else {
                STD_KEYS[row][col - if scientific { 4 } else { 0 }]
            };
            let label = if id == "angle" {
                app.calc.angle.label()
            } else {
                label
            };
            let r = Rect::new(
                x + col as f32 * (key_w + gap),
                cy + row as f32 * (key_h + gap),
                key_w,
                key_h,
            );
            let digit = label.chars().all(|c| c.is_ascii_digit()) && label.len() == 1;
            suite::button(
                text,
                p,
                r,
                label,
                style,
                pal,
                r.contains(app.hover),
                if digit {
                    (key_h * 0.34).clamp(20.0, 30.0)
                } else {
                    (key_h * 0.26).clamp(15.0, 22.0)
                },
            );
            let mut meta =
                HitMeta::button(key_label(id, app.calc.angle.label(), app.lang)).group("Keypad");
            if id == "angle" {
                meta = meta
                    .role(ui::Role::ToggleButton)
                    .checked(app.calc.angle.label() == "RAD");
            }
            if id == "eq" {
                meta = meta.access_key('e').shortcut("Enter");
            }
            app.hits.push_semantic(r, format!("key:{id}"), meta);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_units_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    let cat = &CATEGORIES[app.unit_cat];
    // Conversion card (opaque in Glass, clipped contents).
    let r = Rect::new(x, y, w, 144.0);
    begin_surface_card(p, r, ctx);
    let from = &cat.units[app.unit_from];
    let to = &cat.units[app.unit_to];
    text.draw(
        p,
        &format!("{} ({})", from.name, from.symbol),
        x + 18.0,
        y + 30.0,
        13.0,
        pal.muted,
    );
    text.draw_bold(
        p,
        &app.unit_value.clone(),
        x + 18.0,
        y + 66.0,
        34.0,
        pal.ink,
    );
    text.draw(
        p,
        &format!("{} ({})", to.name, to.symbol),
        x + 18.0,
        y + 94.0,
        13.0,
        pal.muted,
    );
    let result = match app.unit_result() {
        Some(v) if v.is_finite() => format_number(v),
        Some(_) => "Out of range".into(),
        None => "—".into(),
    };
    let mut size = 34.0;
    while size > 18.0 && text.width(&result, size) > w - 160.0 {
        size -= 2.0;
    }
    text.draw_bold(p, &result, x + 18.0, y + 126.0, size, pal.accent_ink);
    app.hits.push_semantic(
        r,
        "unit-field",
        HitMeta::button(format!(
            "Value to convert, {} {} equals {} {}",
            app.unit_value, from.name, result, to.name
        ))
        .role(ui::Role::TextField),
    );
    let swap_r = Rect::new(x + w - 104.0, y + 48.0, 86.0, 36.0);
    suite::button(
        text,
        p,
        swap_r,
        "Swap",
        Btn::Normal,
        pal,
        swap_r.contains(app.hover),
        14.0,
    );
    app.hits.push_semantic(
        swap_r,
        "unit-swap",
        HitMeta::button("Swap from and to units"),
    );

    end_surface_card(p, r, ctx);
    let cy = y + 158.0;
    let list_h = y + h - cy;
    // Category column.
    let cat_w = 150.0;
    suite::heading(text, p, "Category", x, cy + 14.0, pal);
    // Shrink rows so every category stays visible and clickable
    // as the list grows, instead of clipping the tail.
    let row_h = ((list_h - 24.0) / CATEGORIES.len() as f32).min(36.0);
    for (i, c) in CATEGORIES.iter().enumerate() {
        let r = Rect::new(x, cy + 24.0 + i as f32 * row_h, cat_w, row_h - 4.0);
        if cy + 24.0 + i as f32 * row_h + row_h - 4.0 > y + h {
            break;
        }
        let style = if i == app.unit_cat {
            Btn::Selected
        } else {
            Btn::Ghost
        };
        suite::button(text, p, r, c.name, style, pal, r.contains(app.hover), 13.5);
        app.hits.push_semantic(
            r,
            format!("unit-cat:{i}"),
            HitMeta::button(format!("{} category", c.name))
                .role(ui::Role::RadioButton)
                .group("Unit category")
                .selected(i == app.unit_cat)
                .checked(i == app.unit_cat),
        );
    }
    // From / To lists.
    let pad_w = 168.0;
    let lists_x = x + cat_w + 16.0;
    let list_w = ((w - cat_w - pad_w - 48.0) / 2.0).max(120.0);
    for (which, sel, lx) in [
        ("from", app.unit_from, lists_x),
        ("to", app.unit_to, lists_x + list_w + 12.0),
    ] {
        suite::heading(
            text,
            p,
            if which == "from" {
                app.lang.tr("units.from")
            } else {
                app.lang.tr("units.to")
            },
            lx,
            cy + 14.0,
            pal,
        );
        // Shrink rows so every unit stays visible as lists grow.
        let unit_row_h = ((list_h - 24.0) / cat.units.len() as f32).min(36.0);
        for (i, unit) in cat.units.iter().enumerate() {
            let ry = cy + 24.0 + i as f32 * unit_row_h;
            if ry + unit_row_h - 4.0 > y + h {
                break;
            }
            let r = Rect::new(lx, ry, list_w, unit_row_h - 4.0);
            let style = if i == sel { Btn::Selected } else { Btn::Ghost };
            let label = format!("{}  {}", unit.name, unit.symbol);
            suite::button(text, p, r, &label, style, pal, r.contains(app.hover), 13.0);
            app.hits.push_semantic(
                r,
                format!("unit-{which}:{i}"),
                HitMeta::button(format!("Convert {} {} ({})", which, unit.name, unit.symbol))
                    .role(ui::Role::RadioButton)
                    .group(if which == "from" {
                        "Convert from"
                    } else {
                        "Convert to"
                    })
                    .selected(i == sel)
                    .checked(i == sel),
            );
        }
    }
    // Digit pad.
    let pad_x = x + w - pad_w;
    suite::heading(text, p, app.lang.tr("units.value"), pad_x, cy + 14.0, pal);
    let keys: [[&str; 3]; 5] = [
        ["7", "8", "9"],
        ["4", "5", "6"],
        ["1", "2", "3"],
        ["±", "0", "."],
        ["C", "Del", ""],
    ];
    let kw = (pad_w - 16.0) / 3.0;
    let kh = ((list_h - 24.0) / 5.0 - 8.0).min(56.0);
    for (row, row_keys) in keys.iter().enumerate() {
        for (col, label) in row_keys.iter().enumerate() {
            if label.is_empty() {
                continue;
            }
            let r = Rect::new(
                pad_x + col as f32 * (kw + 8.0),
                cy + 24.0 + row as f32 * (kh + 8.0),
                kw,
                kh,
            );
            suite::button(
                text,
                p,
                r,
                label,
                Btn::Normal,
                pal,
                r.contains(app.hover),
                16.0,
            );
            let id = match *label {
                "C" => "unit-clear".to_string(),
                "Del" => "unit-back".to_string(),
                "±" => "unit-neg".to_string(),
                other => format!("unit-digit:{other}"),
            };
            let meta_label = match *label {
                "C" => "Clear value".to_string(),
                "Del" => "Delete digit".to_string(),
                "±" => "Negate value".to_string(),
                "." => "Decimal point".to_string(),
                other => other.to_string(),
            };
            app.hits
                .push_semantic(r, id, HitMeta::button(meta_label).group("Unit value pad"));
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_prog_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    // Base rows card.
    let r = Rect::new(x, y, w, 168.0);
    begin_surface_card(p, r, ctx);
    for (i, base) in [Base::Hex, Base::Dec, Base::Oct, Base::Bin]
        .iter()
        .enumerate()
    {
        let ry = y + 10.0 + i as f32 * 38.0;
        let row = Rect::new(x + 10.0, ry, w - 20.0, 34.0);
        let active = *base == app.prog_base;
        suite::list_row(p, row, pal, row.contains(app.hover), active);
        text.draw_bold(
            p,
            base.label(),
            x + 24.0,
            ry + 23.0,
            13.0,
            if active { pal.accent_ink } else { pal.muted },
        );
        let value = if active && !app.prog_entry.is_empty() {
            app.prog_entry.clone()
        } else {
            crabby_calculator::format_int(app.prog_value, *base, app.prog_word)
        };
        let fitted = text.fit(&value, 17.0, w - 110.0);
        text.draw_right(p, &fitted, x + w - 24.0, ry + 24.0, 17.0, pal.ink, active);
        app.hits.push_semantic(
            row,
            format!("prog-base:{}", base.label()),
            HitMeta::button(format!(
                "{} base, value {}",
                match base {
                    Base::Hex => "Hexadecimal",
                    Base::Dec => "Decimal",
                    Base::Oct => "Octal",
                    Base::Bin => "Binary",
                },
                value
            ))
            .role(ui::Role::RadioButton)
            .group("Number base")
            .selected(active)
            .checked(active),
        );
    }
    if let Some((a, op)) = app.prog_pending {
        let note = format!(
            "{} {} …",
            crabby_calculator::format_int(a, app.prog_base, app.prog_word),
            op.label()
        );
        text.draw(p, &note, x + 24.0, y + 162.0, 12.0, pal.muted);
    }

    end_surface_card(p, r, ctx);
    let mut cy = y + 180.0;
    // Word size + ops row.
    let mut cx = x;
    for word in [
        WordSize::Bits8,
        WordSize::Bits16,
        WordSize::Bits32,
        WordSize::Bits64,
    ] {
        let r = Rect::new(cx, cy, 66.0, 32.0);
        let style = if word == app.prog_word {
            Btn::Selected
        } else {
            Btn::Normal
        };
        suite::button(
            text,
            p,
            r,
            word.label(),
            style,
            pal,
            r.contains(app.hover),
            12.0,
        );
        app.hits.push_semantic(
            r,
            format!("prog-word:{}", word.bits()),
            HitMeta::button(format!("{} word size", word.label()))
                .role(ui::Role::RadioButton)
                .group("Word size")
                .selected(word == app.prog_word)
                .checked(word == app.prog_word),
        );
        cx += 72.0;
    }
    cx += 10.0;
    let ops_x = cx;
    for (i, op) in [
        BitOp::And,
        BitOp::Or,
        BitOp::Xor,
        BitOp::Not,
        BitOp::Shl,
        BitOp::Shr,
        BitOp::Sar,
        BitOp::Rol,
        BitOp::Ror,
        BitOp::Nand,
        BitOp::Nor,
        BitOp::Xnor,
        BitOp::ByteSwap,
    ]
    .iter()
    .enumerate()
    {
        let op = *op;
        if i == 7 {
            cx = ops_x;
            cy += 40.0;
        }
        let r = Rect::new(cx, cy, 68.0, 32.0);
        let pending = app.prog_pending.map(|(_, o)| o) == Some(op);
        suite::button(
            text,
            p,
            r,
            op.label(),
            if pending { Btn::Accent } else { Btn::Normal },
            pal,
            r.contains(app.hover),
            12.0,
        );
        app.hits.push_semantic(
            r,
            format!("prog-op:{}", op.label()),
            HitMeta::button(
                match op {
                    BitOp::And => "Bitwise AND",
                    BitOp::Or => "Bitwise OR",
                    BitOp::Xor => "Bitwise XOR",
                    BitOp::Not => "Bitwise NOT",
                    BitOp::Shl => "Shift left",
                    BitOp::Shr => "Shift right",
                    BitOp::Sar => "Arithmetic shift right",
                    BitOp::Rol => "Rotate left",
                    BitOp::Ror => "Rotate right",
                    BitOp::Nand => "Bitwise NAND",
                    BitOp::Nor => "Bitwise NOR",
                    BitOp::Xnor => "Bitwise XNOR",
                    BitOp::ByteSwap => "Swap byte order",
                }
                .to_string(),
            )
            .group("Bitwise operations")
            .selected(pending),
        );
        cx += 74.0;
    }
    cy += 44.0;

    // Digit pad (left) + bit grid (right).
    let pad_w = (w * 0.42).min(340.0);
    let pad_h = (y + h - cy).max(160.0);
    let keys: [[&str; 4]; 5] = [
        ["7", "8", "9", "A"],
        ["4", "5", "6", "B"],
        ["1", "2", "3", "C"],
        ["0", "D", "E", "F"],
        ["C", "Del", "=", ""],
    ];
    let kw = (pad_w - 24.0) / 4.0;
    let kh = (pad_h - 32.0) / 5.0;
    for (row, row_keys) in keys.iter().enumerate() {
        for (col, label) in row_keys.iter().enumerate() {
            if label.is_empty() {
                continue;
            }
            let r = Rect::new(
                x + col as f32 * (kw + 8.0),
                cy + row as f32 * (kh + 8.0),
                kw,
                kh,
            );
            // Row 4 holds the actions; the hex digit C in row 2
            // is a digit, not Clear (it used to clear the value).
            let (style, id) = match (row, *label) {
                (4, "C") => (Btn::Danger, "prog-clear".to_string()),
                (4, "Del") => (Btn::Normal, "prog-back".to_string()),
                (4, "=") => (Btn::Accent, "prog-eq".to_string()),
                (_, other) => {
                    let d = u32::from_str_radix(other, 16).unwrap_or(99);
                    (
                        if app.prog_base.digit_ok(d) {
                            Btn::Normal
                        } else {
                            Btn::Disabled
                        },
                        format!("prog-digit:{other}"),
                    )
                }
            };
            suite::button(text, p, r, label, style, pal, r.contains(app.hover), 16.0);
            let (meta_label, disabled) = match (row, *label) {
                (4, "C") => ("Clear value".to_string(), false),
                (4, "Del") => ("Delete digit".to_string(), false),
                (4, "=") => ("Equals".to_string(), false),
                (_, other) => {
                    let d = u32::from_str_radix(other, 16).unwrap_or(99);
                    (other.to_string(), !app.prog_base.digit_ok(d))
                }
            };
            app.hits.push_semantic(
                r,
                id,
                HitMeta::button(meta_label)
                    .group("Programmer keypad")
                    .disabled(disabled),
            );
        }
    }

    // Bit grid: 4 rows x 16 bits, MSB first.
    let bits_x = x + pad_w + 20.0;
    let bits_w = x + w - bits_x;
    suite::heading(text, p, "Bits (click to toggle)", bits_x, cy + 14.0, pal);
    let cell = ((bits_w - 15.0 * 4.0) / 16.0).min(34.0);
    for row in 0..4 {
        for col in 0..16 {
            let bit = 63 - (row * 16 + col) as u32;
            let bx = bits_x + col as f32 * (cell + 4.0);
            let by = cy + 28.0 + row as f32 * (cell + 16.0);
            let r = Rect::new(bx, by, cell, cell);
            let in_word = bit < app.prog_word.bits();
            let on = in_word && (app.prog_value >> bit) & 1 == 1;
            if on {
                p.rounded_rect(r, ctx.design.radius_control, pal.accent);
            } else {
                p.rounded_rect(
                    r,
                    ctx.design.radius_control,
                    if in_word {
                        pal.key
                    } else {
                        pal.key.with_alpha(70)
                    },
                );
                p.border(r, ctx.design.radius_control, 1.0, pal.border);
            }
            text.draw_center(
                p,
                if on { "1" } else { "0" },
                bx + cell / 2.0,
                by + cell / 2.0 + 5.0,
                13.0,
                if on {
                    pal.on_accent
                } else if in_word {
                    pal.muted
                } else {
                    pal.faint
                },
                on,
            );
            if col % 4 == 0 {
                text.draw_center(
                    p,
                    &bit.to_string(),
                    bx + cell / 2.0,
                    by + cell + 13.0,
                    10.0,
                    pal.faint,
                    false,
                );
            }
            if in_word {
                app.hits.push_semantic(
                    r,
                    format!("prog-bit:{bit}"),
                    HitMeta::button(format!("Bit {bit}"))
                        .role(ui::Role::ToggleButton)
                        .group("Bits")
                        .checked(on),
                );
            }
        }
    }
    let signed = app.prog_word.signed(app.prog_value);
    // Exact integer text: an f64 cast would round 64-bit
    // values beyond 2^53 and display a different number.
    let note = format!("Signed {} value: {}", app.prog_word.label(), signed);
    text.draw(
        p,
        &note,
        bits_x,
        cy + 28.0 + 4.0 * (cell + 16.0) + 16.0,
        12.5,
        pal.muted,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn step_date(date: Date, part: &str, delta: i64) -> Date {
    match part {
        "d" => date.add_days(delta),
        "m" => {
            let total = date
                .year
                .saturating_mul(12)
                .saturating_add(date.month as i64 - 1)
                .saturating_add(delta);
            let year = total.div_euclid(12);
            let month = total.rem_euclid(12) as u32 + 1;
            let day = date
                .day
                .min(crabby_calculator::analysis::days_in_month(year, month));
            Date::new(year, month, day).unwrap_or(date)
        }
        _ => {
            let year = date.year.saturating_add(delta);
            let day = date
                .day
                .min(crabby_calculator::analysis::days_in_month(year, date.month));
            Date::new(year, date.month, day).unwrap_or(date)
        }
    }
}

/// Theme-aware slot colours: deep crab / teal / green / amber
/// on Light paper, bright equivalents on Dark/Glass paper.
pub(crate) fn graph_color(pal: &Pal, index: usize) -> Color {
    // Accent / teal / good / warn from the shared palette
    // (accent-ink reads AA on the opaque plot card in every
    // theme; high contrast keeps its AAA tokens).
    match index % 4 {
        0 => pal.accent_ink,
        1 => pal.info,
        2 => pal.good,
        _ => pal.warn,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_graph_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    // Defensive: a stale/hostile selected index must not
    // panic the draw (graph state normally maintains this).
    let sel = app
        .graph
        .selected
        .min(app.graph.functions.len().saturating_sub(1));
    let sel_color = graph_color(pal, sel);
    // Expression field for the selected slot: yN = <expr in x>
    let field = Rect::new(x, y, w - 196.0, 46.0);
    begin_surface_card(p, field, ctx);
    text.draw(
        p,
        &format!("{} =", GraphFunction::label(sel)),
        x + 18.0,
        y + 30.0,
        18.0,
        sel_color,
    );
    let shown = text.fit(
        &app.graph.selected_expr().to_string(),
        18.0,
        field.width() - 110.0,
    );
    text.draw(p, &shown, x + 74.0, y + 30.0, 18.0, pal.ink);
    text.draw_right(
        p,
        "radians",
        field.x() + field.width() - 16.0,
        y + 30.0,
        12.0,
        pal.faint,
        false,
    );
    app.hits.push_semantic(
        field,
        "graph-field",
        HitMeta::button(format!(
            "Function {} expression in x, radians: {}",
            GraphFunction::label(sel),
            if app.graph.selected_expr().is_empty() {
                "(empty)"
            } else {
                app.graph.selected_expr()
            }
        ))
        .role(ui::Role::TextField),
    );
    end_surface_card(p, field, ctx);
    // Selected-slot colour ring over the field card edge.
    p.border(
        field,
        ctx.design.radius_card,
        1.6,
        sel_color.with_alpha(170),
    );
    for (i, (label, id)) in [
        ("-", "graph-zoom-out"),
        ("+", "graph-zoom-in"),
        ("Clear", "graph-clear"),
    ]
    .iter()
    .enumerate()
    {
        let bw = if *label == "Clear" { 76.0 } else { 48.0 };
        let bx = x + w - 184.0 + i as f32 * 56.0;
        let r = Rect::new(bx, y + 4.0, bw, 38.0);
        crate::chrome::small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            *id,
            HitMeta::button(match *id {
                "graph-zoom-out" => "Zoom out",
                "graph-zoom-in" => "Zoom in",
                _ => "Clear selected function",
            }),
        );
    }
    // Presets apply to the selected slot.
    let presets = [
        "sin(x) + x/4",
        "x^2 - 2",
        "cos(x)*x/3",
        "1/x",
        "sqrt(x)",
        "tan(x)",
    ];
    let mut px = x;
    let py = y + 58.0;
    for preset in presets {
        let bw = text.width(preset, 12.5) + 28.0;
        if px + bw > x + w {
            break;
        }
        let r = Rect::new(px, py, bw, 32.0);
        let active = app.graph.selected_expr() == preset;
        crate::chrome::small_button(
            text,
            p,
            r,
            preset,
            if active { Btn::Selected } else { Btn::Normal },
            pal,
            r.contains(app.hover),
        );
        app.hits.push_semantic(
            r,
            format!("graph-preset:{preset}"),
            HitMeta::button(format!("Preset {preset}"))
                .group("Graph presets")
                .selected(active),
        );
        px += bw + 8.0;
    }

    // Legend: one chip per slot (click chip to select/edit,
    // click its colour swatch to show/hide, x removes it),
    // plus an add chip while a slot is free.
    let legend_y = y + 100.0;
    let slots = app.graph.functions.len();
    let chips = slots + usize::from(slots < MAX_GRAPH_FUNCTIONS);
    let chip_w = (w - (chips - 1) as f32 * 8.0) / chips as f32;
    for i in 0..chips {
        let r = Rect::new(x + i as f32 * (chip_w + 8.0), legend_y, chip_w, 38.0);
        if i == slots {
            crate::chrome::small_button(
                text,
                p,
                r,
                "+ Add function",
                Btn::Ghost,
                pal,
                r.contains(app.hover),
            );
            app.hits
                .push_semantic(r, "graph-add", HitMeta::button("Add function"));
            continue;
        }
        let f = app.graph.functions[i].clone();
        let color = graph_color(pal, i);
        let selected = i == sel;
        let fill = if selected { pal.card_sel } else { pal.paper };
        p.rounded_rect(r, ctx.design.radius_control, fill);
        p.border(
            r,
            ctx.design.radius_control,
            if selected { 1.8 } else { 1.0 },
            if selected { color } else { pal.border },
        );
        app.hits.push_semantic(
            r,
            format!("graph-select:{i}"),
            HitMeta::button(format!(
                "Edit function {} = {}{}",
                GraphFunction::label(i),
                if f.expr.trim().is_empty() {
                    "(empty)"
                } else {
                    f.expr.trim()
                },
                if f.visible { "" } else { ", hidden" }
            ))
            .group("Graph functions")
            .selected(selected),
        );
        // Visibility swatch: filled = shown, hollow = hidden.
        let sw = Rect::new(r.x() + 8.0, r.y() + 11.0, 16.0, 16.0);
        if f.visible {
            p.rounded_rect(sw, 4.0, color);
        } else {
            p.border(sw, 4.0, 1.6, color.with_alpha(150));
            p.line(
                Point::new(sw.x() + 2.0, sw.y() + 14.0),
                Point::new(sw.x() + 14.0, sw.y() + 2.0),
                1.6,
                color.with_alpha(150),
            );
        }
        app.hits.push_semantic(
            Rect::new(r.x() + 2.0, r.y() + 4.0, 28.0, 30.0),
            format!("graph-toggle:{i}"),
            HitMeta::button(format!("Show function {}", GraphFunction::label(i)))
                .role(ui::Role::ToggleButton)
                .group("Function visibility")
                .checked(f.visible),
        );
        let ink = if f.visible { pal.ink } else { pal.faint };
        let label = format!(
            "{} = {}{}",
            GraphFunction::label(i),
            if f.expr.trim().is_empty() {
                "(empty)"
            } else {
                f.expr.trim()
            },
            if f.visible { "" } else { "  hidden" }
        );
        let shown = text.fit(&label, 12.5, chip_w - 62.0);
        text.draw(p, &shown, r.x() + 32.0, r.y() + 24.0, 12.5, ink);
        if slots > 1 {
            let xr = Rect::new(r.x() + chip_w - 28.0, r.y() + 5.0, 24.0, 28.0);
            text.draw_center(
                p,
                "x",
                xr.x() + 12.0,
                xr.y() + 19.0,
                13.0,
                if xr.contains(app.hover) {
                    pal.danger
                } else {
                    pal.faint
                },
                false,
            );
            app.hits.push_semantic(
                xr,
                format!("graph-remove:{i}"),
                HitMeta::button(format!("Remove function {}", GraphFunction::label(i))),
            );
        }
    }

    // Plot card.
    let plot = Rect::new(x, y + 150.0, w, h - 150.0);
    begin_surface_card(p, plot, ctx);
    let range = app.graph.range;
    let y_range = range * (plot.height() / plot.width()) as f64;
    let to_px = |vx: f64, vy: f64| -> Point {
        Point::new(
            plot.x() + ((vx + range) / (2.0 * range)) as f32 * plot.width(),
            plot.y() + plot.height() - ((vy + y_range) / (2.0 * y_range)) as f32 * plot.height(),
        )
    };
    // Gridlines at a 1/2/5 step.
    let step = {
        let raw = range / 5.0;
        let mag = 10f64.powf(raw.log10().floor());
        [1.0, 2.0, 5.0, 10.0]
            .iter()
            .map(|m| m * mag)
            .find(|s| *s >= raw)
            .unwrap_or(10.0 * mag)
    };
    let mut gx = (-range / step).ceil() * step;
    while gx <= range {
        let a = to_px(gx, -y_range);
        let b = to_px(gx, y_range);
        let axis = gx.abs() < step * 0.01;
        p.line(
            a,
            b,
            if axis { 1.8 } else { 1.0 },
            if axis {
                pal.muted
            } else {
                pal.border.with_alpha(130)
            },
        );
        if !axis {
            text.draw_center(
                p,
                &format_number(gx),
                a.x.clamp(plot.x() + 16.0, plot.x() + plot.width() - 16.0),
                plot.y() + plot.height() - 8.0,
                11.0,
                pal.faint,
                false,
            );
        }
        gx += step;
    }
    let mut gy = (-y_range / step).ceil() * step;
    while gy <= y_range {
        let a = to_px(-range, gy);
        let b = to_px(range, gy);
        let axis = gy.abs() < step * 0.01;
        p.line(
            a,
            b,
            if axis { 1.8 } else { 1.0 },
            if axis {
                pal.muted
            } else {
                pal.border.with_alpha(130)
            },
        );
        if !axis {
            text.draw(
                p,
                &format_number(gy),
                plot.x() + 8.0,
                a.y - 4.0,
                11.0,
                pal.faint,
            );
        }
        gy += step;
    }
    text.draw(
        p,
        "0",
        to_px(0.0, 0.0).x + 6.0,
        to_px(0.0, 0.0).y + 16.0,
        11.0,
        pal.faint,
    );

    p.push_rounded_clip(plot, render::CornerRadii::uniform(ctx.design.radius_card));
    // Curves: every visible slot in its colour, selected
    // thickest; sampling breaks at errors/asymptotes.
    let mut any = false;
    for (i, samples) in sample_visible(&app.graph.functions, -range, range, 560, 0.3 * y_range) {
        let color = graph_color(pal, i);
        let width = if i == sel { 3.2 } else { 2.4 };
        let mut prev: Option<Point> = None;
        for s in samples {
            match s.y {
                Some(vy) if vy.abs() <= y_range * 1.6 => {
                    let pt = to_px(s.x, vy);
                    if let Some(pp) = prev {
                        p.line(pp, pt, width, color);
                        any = true;
                    }
                    prev = Some(pt);
                }
                _ => prev = None,
            }
        }
    }

    // Intersections + selected analysis, cached on the exact
    // function set so hover redraws stay cheap.
    let cache_key = format!(
        "{}|{}|{}",
        range.to_bits(),
        sel,
        app.graph
            .functions
            .iter()
            .map(|f| format!("{}:{}", f.visible as u8, f.expr))
            .collect::<Vec<_>>()
            .join(";")
    );
    if app.graph_cache.as_ref().map(|(k, _, _)| k) != Some(&cache_key) {
        let points = find_intersections(&app.graph.functions, -range, range);
        let summary = if app.graph.selected_expr().trim().is_empty() {
            String::new()
        } else {
            analysis_summary(app.graph.selected_expr(), -range, range)
        };
        app.graph_cache = Some((cache_key, points, summary));
    }
    let (_, points, summary) = app.graph_cache.clone().unwrap();
    for pt in &points {
        if pt.y.abs() <= y_range {
            let c = to_px(pt.x, pt.y);
            p.circle(c, 5.5, pal.paper);
            p.circle_border(c, 5.5, 2.0, pal.ink);
            p.circle(c, 2.0, pal.ink);
        }
    }

    if app.graph.visible_count() == 0 {
        text.draw_center(
            p,
            "No visible function: show a legend slot or type an expression in x",
            plot.x() + plot.width() / 2.0,
            plot.y() + plot.height() / 2.0,
            15.0,
            pal.muted,
            false,
        );
    } else if !any {
        text.draw_center(
            p,
            "Nothing to plot in this range (check the expressions)",
            plot.x() + plot.width() / 2.0,
            plot.y() + plot.height() / 2.0,
            15.0,
            pal.danger,
            false,
        );
    }

    // Trace follows the selected function: hover x inside the
    // plot, else x = 0. Marker only when the slot is visible.
    let trace_x = if plot.contains(app.hover) {
        -range + 2.0 * range * ((app.hover.x - plot.x()) / plot.width()) as f64
    } else {
        0.0
    };
    let trace = trace_selected(&app.graph, trace_x);
    if let Some((_, ty, _)) = trace {
        if app.graph.functions[sel].visible && ty.abs() <= y_range {
            let c = to_px(trace_x, ty);
            p.line(
                Point::new(c.x, plot.y() + 64.0),
                Point::new(c.x, plot.y() + plot.height() - 20.0),
                1.0,
                sel_color.with_alpha(110),
            );
            p.circle(c, 6.0, sel_color);
            p.circle_border(c, 6.0, 1.8, pal.paper);
        }
    }
    p.pop_clip();
    let round = |v: f64| format_number((v * 1e6).round() / 1e6);
    let trace_line = match trace {
        Some((slot, ty, slope)) => format!(
            "Trace {}: x = {}, y = {}{}",
            GraphFunction::label(slot),
            round(trace_x),
            round(ty),
            slope
                .map(|s| format!(", slope = {}", round(s)))
                .unwrap_or_default()
        ),
        None => format!(
            "Trace {}: undefined at x = {}",
            GraphFunction::label(sel),
            round(trace_x)
        ),
    };
    let inter_line = if app.graph.visible_count() >= 2 {
        intersection_summary(&points)
    } else {
        "Show a second function to compute intersections".into()
    };
    let lines = [
        inter_line,
        format!("{}: {summary}", GraphFunction::label(sel)),
        trace_line,
    ];
    let panel = Rect::new(
        plot.x() + 8.0,
        plot.y() + 8.0,
        (plot.width() - 16.0).min(780.0),
        60.0,
    );
    p.rounded_rect(panel, ctx.design.radius_control, pal.paper.with_alpha(215));
    p.border(
        panel,
        ctx.design.radius_control,
        1.0,
        pal.border.with_alpha(160),
    );
    for (row, line) in lines.iter().enumerate() {
        if line.trim().ends_with(':') {
            continue;
        }
        let shown = text.fit(line, 13.0, panel.width() - 12.0);
        text.draw(
            p,
            &shown,
            plot.x() + 14.0,
            plot.y() + 24.0 + row as f32 * 20.0,
            13.0,
            if row == 2 { pal.ink } else { pal.muted },
        );
    }
    end_surface_card(p, plot, ctx);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn draw_date_stats_tab(
    app: &mut App,
    text: &Text,
    p: &mut Painter,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    ctx: &DrawCtx,
) {
    let pal = &ctx.pal;
    let col_w = (w - 16.0) / 2.0;
    // ---- left: dates + loan ----
    let left = Rect::new(x, y, col_w, h);
    begin_surface_card(p, left, ctx);
    suite::heading(text, p, "Date difference", x + 18.0, y + 30.0, pal);
    let mut cy = y + 48.0;
    for (which, label, date) in [("a", "From", app.date_a), ("b", "To", app.date_b)] {
        text.draw(p, label, x + 18.0, cy + 20.0, 13.0, pal.muted);
        text.draw_bold(
            p,
            &format!("{} ({})", date.label(), date.weekday_name()),
            x + 70.0,
            cy + 20.0,
            15.0,
            pal.ink,
        );
        cy += 30.0;
        // Y / M / D steppers.
        let mut bx = x + 18.0;
        for (part, name) in [("y", "Year"), ("m", "Month"), ("d", "Day")] {
            text.draw(p, name, bx, cy + 20.0, 12.0, pal.faint);
            bx += 44.0;
            for (sign, delta) in [("-", -1i64), ("+", 1i64)] {
                let r = Rect::new(bx, cy, 34.0, 30.0);
                crate::chrome::small_button(
                    text,
                    p,
                    r,
                    sign,
                    Btn::Normal,
                    pal,
                    r.contains(app.hover),
                );
                app.hits.push_semantic(
                    r,
                    format!("date-step:{which}:{part}:{delta}"),
                    HitMeta::button(format!(
                        "{} date {} {}",
                        if which == "a" { "From" } else { "To" },
                        name.to_ascii_lowercase(),
                        if delta < 0 { "minus" } else { "plus" }
                    )),
                );
                bx += 40.0;
            }
            bx += 10.0;
        }
        cy += 44.0;
    }
    let days = app.date_a.days_until(app.date_b);
    let breakdown = if days >= 0 {
        breakdown_between(app.date_a, app.date_b)
    } else {
        breakdown_between(app.date_b, app.date_a)
    };
    let (yy, mm, dd) = breakdown.unwrap_or((0, 0, 0));
    text.draw_bold(
        p,
        &format!("{} days", format_number(days as f64)),
        x + 18.0,
        cy + 26.0,
        26.0,
        pal.accent_ink,
    );
    text.draw(
        p,
        &format!(
            "= {yy} years, {mm} months, {dd} days{}",
            if days < 0 { " (To is before From)" } else { "" }
        ),
        x + 18.0,
        cy + 52.0,
        13.5,
        pal.muted,
    );
    let (iso_y, iso_w, _) = app.date_a.iso_week();
    text.draw(
        p,
        &format!(
            "{} business days (Mon-Fri)  ·  From is ISO {iso_y}-W{iso_w:02}, day {}",
            format_number(business_days_between(app.date_a, app.date_b) as f64),
            app.date_a.day_of_year()
        ),
        x + 18.0,
        cy + 74.0,
        13.0,
        pal.muted,
    );
    cy += 98.0;
    // Add days.
    text.draw(p, "From + days:", x + 18.0, cy + 20.0, 13.0, pal.muted);
    let mut bx = x + 118.0;
    for (label, delta) in [("-30", -30i64), ("-1", -1), ("+1", 1), ("+30", 30)] {
        let r = Rect::new(bx, cy, 48.0, 30.0);
        crate::chrome::small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            format!("add-days:{delta}"),
            HitMeta::button(format!(
                "Add {} days {}",
                delta.abs(),
                if delta < 0 { "less" } else { "more" }
            )),
        );
        bx += 54.0;
    }
    let landed = app.date_a.add_days(app.add_days);
    text.draw(
        p,
        &format!(
            "{} days -> {} ({})",
            app.add_days,
            landed.label(),
            landed.weekday_name()
        ),
        x + 18.0,
        cy + 56.0,
        13.5,
        pal.ink,
    );
    cy += 84.0;
    // Loan.
    suite::heading(text, p, "Loan", x + 18.0, cy + 16.0, pal);
    cy += 28.0;
    for (label, value, key, step) in [
        (
            "Principal",
            format!("${}", format_number(app.loan_principal)),
            "principal",
            10_000.0,
        ),
        ("Rate %", format!("{:.2}", app.loan_rate), "rate", 0.25),
        ("Years", format!("{}", app.loan_years), "years", 1.0),
    ] {
        text.draw(p, label, x + 18.0, cy + 20.0, 13.0, pal.muted);
        text.draw_bold(p, &value, x + 110.0, cy + 20.0, 14.5, pal.ink);
        let mut bx = x + col_w - 92.0;
        for (sign, delta) in [("-", -step), ("+", step)] {
            let r = Rect::new(bx, cy, 38.0, 30.0);
            crate::chrome::small_button(text, p, r, sign, Btn::Normal, pal, r.contains(app.hover));
            app.hits.push_semantic(
                r,
                format!("loan-step:{key}:{delta}"),
                HitMeta::button(format!(
                    "Loan {} {}",
                    label.to_ascii_lowercase(),
                    if delta < 0.0 { "minus" } else { "plus" }
                )),
            );
            bx += 44.0;
        }
        cy += 40.0;
    }
    match loan(app.loan_principal, app.loan_rate, app.loan_years * 12) {
        Some(l) => {
            text.draw_bold(
                p,
                &format!("${:.2} / month", l.monthly_payment),
                x + 18.0,
                cy + 24.0,
                20.0,
                pal.accent_ink,
            );
            text.draw(
                p,
                &format!(
                    "Total ${}  ·  interest ${}",
                    format_number((l.total_paid * 100.0).round() / 100.0),
                    format_number((l.total_interest * 100.0).round() / 100.0)
                ),
                x + 18.0,
                cy + 48.0,
                13.0,
                pal.muted,
            );
            app.hits.push_semantic(
                Rect::new(x + 18.0, cy, col_w - 36.0, 56.0),
                "loan-result",
                HitMeta::button(format!(
                    "Loan payment ${:.2} per month, total ${}, interest ${}",
                    l.monthly_payment,
                    format_number((l.total_paid * 100.0).round() / 100.0),
                    format_number((l.total_interest * 100.0).round() / 100.0)
                ))
                .role(ui::Role::StatusBar)
                .disabled(true),
            );
        }
        None => {
            text.draw(
                p,
                "Loan terms out of range (check principal, rate, years).",
                x + 18.0,
                cy + 24.0,
                13.5,
                pal.muted,
            );
        }
    }

    end_surface_card(p, left, ctx);
    // ---- right: statistics ----
    let rx = x + col_w + 16.0;
    let right = Rect::new(rx, y, col_w, h);
    begin_surface_card(p, right, ctx);
    suite::heading(text, p, "Statistics", rx + 18.0, y + 30.0, pal);
    text.draw(
        p,
        "Dataset (comma or space separated)",
        rx + 18.0,
        y + 56.0,
        12.5,
        pal.muted,
    );
    let field = Rect::new(rx + 18.0, y + 66.0, col_w - 36.0, 42.0);
    draw_field(p, field, ctx, app.focus_stats);
    let shown = text.fit(&app.stats_text.clone(), 15.0, field.width() - 24.0);
    text.draw(p, &shown, field.x() + 12.0, y + 93.0, 15.0, pal.ink);
    app.hits.push_semantic(
        field,
        "stats-field",
        HitMeta::button(format!(
            "Dataset, comma or space separated numbers: {}",
            if app.stats_text.is_empty() {
                "(empty)"
            } else {
                &app.stats_text
            }
        ))
        .role(ui::Role::TextField),
    );
    let mut px = rx + 18.0;
    for (label, data) in [
        ("Textbook set", "2, 4, 4, 4, 5, 5, 7, 9"),
        ("1..10", "1,2,3,4,5,6,7,8,9,10"),
        ("Clear", ""),
    ] {
        let bw = text.width(label, 12.5) + 28.0;
        let r = Rect::new(px, y + 118.0, bw, 32.0);
        crate::chrome::small_button(text, p, r, label, Btn::Normal, pal, r.contains(app.hover));
        app.hits.push_semantic(
            r,
            format!("stats-preset:{data}"),
            HitMeta::button(format!("Dataset preset {label}")).group("Dataset presets"),
        );
        px += bw + 8.0;
    }
    let mut sy = y + 178.0;
    match parse_dataset(&app.stats_text).and_then(|v| {
        summarize(&v)
            .map(|s| (v, s))
            .ok_or_else(|| "no usable numbers".to_string())
    }) {
        Ok((values, s)) => {
            let modes = if s.modes.is_empty() {
                "none".to_string()
            } else {
                s.modes
                    .iter()
                    .map(|m| format_number(*m))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let rows: Vec<(&str, String)> = vec![
                ("Count", format!("{}", s.count)),
                ("Sum", format_number(s.sum)),
                ("Mean", format_number(s.mean)),
                ("Median", format_number(s.median)),
                ("Mode", modes),
                (
                    "Min / Max",
                    format!("{} / {}", format_number(s.min), format_number(s.max)),
                ),
                ("Range", format_number(s.range)),
                ("Std dev (population)", format_number(s.stdev_population)),
                (
                    "Std dev (sample)",
                    s.stdev_sample
                        .map(format_number)
                        .unwrap_or_else(|| "n/a".into()),
                ),
                (
                    "Q1 / Q3",
                    format!("{} / {}", format_number(s.q1), format_number(s.q3)),
                ),
                ("IQR", format_number(s.iqr)),
                (
                    "Geometric mean",
                    geometric_mean(&values)
                        .map(format_number)
                        .unwrap_or_else(|| "n/a (needs positives)".into()),
                ),
                ("Outliers (1.5 IQR)", {
                    let o = outliers(&values);
                    if o.is_empty() {
                        "none".into()
                    } else {
                        o.iter()
                            .map(|v| format_number(*v))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                }),
                ("Trend vs index (regression)", {
                    let xs: Vec<f64> = (0..values.len()).map(|i| i as f64).collect();
                    match linear_regression(&xs, &values) {
                        Some(r) => format!(
                            "y = {}x {} {} (r = {})",
                            format_number((r.slope * 1000.0).round() / 1000.0),
                            if r.intercept < 0.0 { "-" } else { "+" },
                            format_number((r.intercept.abs() * 1000.0).round() / 1000.0),
                            r.r.map(|v| format_number((v * 1000.0).round() / 1000.0))
                                .unwrap_or_else(|| "n/a (constant)".into())
                        ),
                        None => "n/a".into(),
                    }
                }),
                (
                    "P10 / P90 / P99",
                    format!(
                        "{} / {} / {}",
                        percentile(&values, 10.0)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into()),
                        percentile(&values, 90.0)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into()),
                        percentile(&values, 99.0)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into())
                    ),
                ),
                (
                    "Trimmed mean (10%) / MAD",
                    format!(
                        "{} / {}",
                        trimmed_mean(&values, 0.1)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into()),
                        median_absolute_deviation(&values)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into())
                    ),
                ),
                (
                    "Std error / Spearman vs index",
                    format!(
                        "{} / {}",
                        standard_error_mean(&values)
                            .map(|v| format_number((v * 1000.0).round() / 1000.0))
                            .unwrap_or_else(|| "n/a".into()),
                        spearman_correlation(
                            &(0..values.len()).map(|i| i as f64).collect::<Vec<_>>(),
                            &values
                        )
                        .map(|v| format_number((v * 1000.0).round() / 1000.0))
                        .unwrap_or_else(|| "n/a".into())
                    ),
                ),
                (
                    app.lang.tr("stats.skew_kurtosis"),
                    shape(&values)
                        .map(|sh| {
                            format!(
                                "{} / {}",
                                format_number((sh.skewness * 1000.0).round() / 1000.0),
                                format_number((sh.excess_kurtosis * 1000.0).round() / 1000.0)
                            )
                        })
                        .unwrap_or_else(|| "n/a (constant)".into()),
                ),
                (
                    app.lang.tr("stats.harmonic_rms"),
                    format!(
                        "{} / {}",
                        harmonic_mean(&values)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a (needs positives)".into()),
                        root_mean_square(&values)
                            .map(format_number)
                            .unwrap_or_else(|| "n/a".into())
                    ),
                ),
                (
                    "Max percentile / z",
                    format!(
                        "{} / {}",
                        percentile_rank(&values, s.max)
                            .map(|v| format!("{v:.0}%"))
                            .unwrap_or_else(|| "n/a".into()),
                        z_score(&values, s.max)
                            .map(|v| format_number((v * 100.0).round() / 100.0))
                            .unwrap_or_else(|| "n/a".into())
                    ),
                ),
            ];
            for (label, value) in rows {
                text.draw(p, label, rx + 18.0, sy, 13.5, pal.muted);
                text.draw_right(p, &value, rx + col_w - 18.0, sy, 14.5, pal.ink, true);
                sy += 20.0;
                p.line(
                    Point::new(rx + 18.0, sy - 5.0),
                    Point::new(rx + col_w - 18.0, sy - 5.0),
                    1.0,
                    pal.border.with_alpha(110),
                );
            }
            // Freedman-Diaconis histogram (engine bins).
            let bins = histogram(&values);
            if !bins.is_empty() && sy + 64.0 < y + h {
                text.draw(p, "Histogram", rx + 18.0, sy + 14.0, 12.5, pal.muted);
                let max_count = bins.iter().map(|b| b.count).max().unwrap_or(1) as f32;
                let bw = (col_w - 36.0) / bins.len() as f32;
                for (i, bin) in bins.iter().enumerate() {
                    let bh = 34.0 * bin.count as f32 / max_count;
                    p.rounded_rect(
                        Rect::new(
                            rx + 18.0 + i as f32 * bw + 1.0,
                            sy + 56.0 - bh,
                            (bw - 2.0).max(2.0),
                            bh.max(2.0),
                        ),
                        3.0,
                        pal.accent.with_alpha(200),
                    );
                }
                text.draw(
                    p,
                    &format!(
                        "{} to {}",
                        format_number(bins.first().unwrap().lo),
                        format_number(bins.last().unwrap().hi)
                    ),
                    rx + 18.0,
                    sy + 72.0,
                    11.5,
                    pal.faint,
                );
            }
        }
        Err(e) => {
            text.draw(p, &e, rx + 18.0, sy, 14.0, pal.danger);
            text.draw(
                p,
                "Click the field and type numbers separated by commas.",
                rx + 18.0,
                sy + 26.0,
                12.5,
                pal.muted,
            );
        }
    }
    end_surface_card(p, right, ctx);
}
