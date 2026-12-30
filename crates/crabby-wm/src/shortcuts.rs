//! Keyboard shortcut registry: chord parsing/formatting,
//! conflict detection, and the default Crabby WM keymap.
//! Registration is model-only until a compositor/global-hotkey
//! channel exists (see `probe`); conflicts are still detected
//! here so the keymap is always internally consistent.

use crate::model::{Direction, LayoutKind, SnapZone};

/// Most bindings one registry will hold. The default keymap
/// uses a few dozen; without a cap a hostile registration
/// loop grows the registry (and every linear conflict scan)
/// without bound.
pub const MAX_SHORTCUTS: usize = 512;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Chord {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub sup: bool,
    /// Canonical key name: "Tab", "Left", "1", "H", "Space", ...
    pub key: String,
}

impl std::fmt::Debug for Chord {
    /// A forged key may be secret-shaped text pasted into a
    /// chord; `format()` already refuses to echo it, and a
    /// stray `{:?}` must not leak it either. Only a valid
    /// key (canonicalised) is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key = if valid_key_name(&self.key) && !is_modifier_name(&self.key) {
            canonical_key(&self.key)
        } else {
            "<invalid>".to_string()
        };
        f.debug_struct("Chord")
            .field("ctrl", &self.ctrl)
            .field("alt", &self.alt)
            .field("shift", &self.shift)
            .field("sup", &self.sup)
            .field("key", &key)
            .finish()
    }
}

impl Chord {
    pub fn new(key: &str) -> Chord {
        Chord {
            ctrl: false,
            alt: false,
            shift: false,
            sup: false,
            // A fabricated/hostile key name mints no chord
            // identity; constructors share parse's key grammar.
            key: if valid_key_name(key) {
                canonical_key(key)
            } else {
                String::new()
            },
        }
    }
    pub fn alt(key: &str) -> Chord {
        Chord {
            alt: true,
            ..Chord::new(key)
        }
    }
    pub fn sup(key: &str) -> Chord {
        Chord {
            sup: true,
            ..Chord::new(key)
        }
    }
    pub fn sup_shift(key: &str) -> Chord {
        Chord {
            sup: true,
            shift: true,
            ..Chord::new(key)
        }
    }

    /// Parse the exact `format()` grammar: "Super+Shift+1",
    /// "Alt+Tab", "Ctrl+Alt+T" (proof170: no aliases/case).
    pub fn parse(s: &str) -> Result<Chord, String> {
        let mut chord = Chord::new("");
        if s.len() > 64 {
            return Err("chord too long".into());
        }
        // Empty segments ("Ctrl++T", "+T", "Ctrl+") are
        // malformed, not silently dropped; padded segments
        // ("Ctrl + T") are a second spelling, not repaired.
        if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("padded chord segment".into());
        }
        let parts: Vec<&str> = s.split('+').collect();
        if parts.iter().any(|p| p.is_empty()) {
            return Err("empty chord segment".into());
        }
        let mut last_rank: Option<usize> = None;
        for part in &parts[..parts.len() - 1] {
            let (rank, slot) = match *part {
                "Ctrl" => (0, &mut chord.ctrl),
                "Alt" => (1, &mut chord.alt),
                "Super" => (2, &mut chord.sup),
                "Shift" => (3, &mut chord.shift),
                _ => return Err("unknown modifier".into()),
            };
            if last_rank.is_some_and(|r| rank <= r) {
                return Err("modifier out of order".into());
            }
            last_rank = Some(rank);
            if *slot {
                return Err("duplicate modifier".into());
            }
            *slot = true;
        }
        let raw_key = parts[parts.len() - 1];
        // A modifier alone is not a key, and the key must be a
        // plain name: no spaces, controls or format chars.
        if matches!(raw_key, "Ctrl" | "Alt" | "Shift" | "Super")
            || !valid_key_name(raw_key)
            || canonical_key(raw_key) != raw_key
        {
            return Err("bad chord key".into());
        }
        chord.key = canonical_key(raw_key);
        if chord.key.is_empty() {
            return Err("chord has no key".into());
        }
        Ok(chord)
    }

    pub fn format(&self) -> String {
        let mut out = String::new();
        if self.ctrl {
            out.push_str("Ctrl+");
        }
        if self.alt {
            out.push_str("Alt+");
        }
        if self.sup {
            out.push_str("Super+");
        }
        if self.shift {
            out.push_str("Shift+");
        }
        out.push_str(&clean_key_for_format(&self.key));
        out
    }
}

/// A forged struct literal can carry ESC/control/format
/// characters (or a `+` that forges a modifier) in `key`;
/// `format()` is display/terminal-bound, so it never echoes
/// them raw. A valid key is canonicalised (`tab`/`return`/
/// `f12`/`a` format as `Tab`/`Enter`/`F12`/`A`), so the
/// output stays inside the exact grammar `parse` accepts.
/// An invalid key is sanitised and capped, `+`/whitespace
/// stripped, and a result that is empty or modifier-like
/// (`Ctrl`, `alt`, `+Alt` after stripping) becomes
/// `<invalid>` rather than forging a modifier segment.
fn clean_key_for_format(key: &str) -> String {
    if valid_key_name(key) && !is_modifier_name(key) {
        return canonical_key(key);
    }
    // wm6: never echo a forged/invalid key verbatim; it may
    // be secret-shaped text pasted into a chord.
    let _ = key;
    "<invalid>".into()
}

fn is_modifier_name(key: &str) -> bool {
    // wm7: cap before allocating a lowercase copy of a forged
    // megabyte key.
    if key.len() > 16 {
        return false;
    }
    matches!(
        key.to_ascii_lowercase().as_str(),
        "ctrl" | "control" | "alt" | "shift" | "super" | "win" | "meta" | "cmd" | "command"
    )
}

impl Chord {
    /// Canonical form for registry comparisons: a forged
    /// struct literal (`key: "tab"`) is the same physical
    /// chord as `Chord::alt("Tab")` and must conflict.
    fn canonical(&self) -> Chord {
        Chord {
            key: canonical_key(&self.key),
            ..*self
        }
    }
    fn is_valid(&self) -> bool {
        // Canonicalised first (register/rebind/lookup all
        // canonicalise), so a forged `tab` is valid and
        // conflicts, while a fabricated name (`Banana`,
        // `F25`, a modifier alone) never registers.
        !self.key.trim().is_empty() && !is_modifier_name(&self.key) && valid_key_name(&self.key)
    }
}

/// The key grammar both constructors and parse accept: one
/// plain character, a named key, or F1..=F24 spelled
/// canonically. Unknown multi-letter names ("Banana",
/// "F25", "01") fabricate a key that does not exist.
fn valid_key_name(k: &str) -> bool {
    if k.len() > 16 {
        return false;
    }
    if k.len() == 1 {
        return k.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '-' | '_' | '[' | ']' | ';' | ',' | '.' | '/' | '\\' | '=' | '`' | '\''
                )
        });
    }
    let lower = k.to_ascii_lowercase();
    if let Some(n) = lower.strip_prefix('f') {
        if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
            return !n.starts_with('0') && n.parse::<u32>().is_ok_and(|v| (1..=24).contains(&v));
        }
    }
    matches!(
        lower.as_str(),
        "tab"
            | "space"
            | "enter"
            | "return"
            | "escape"
            | "esc"
            | "left"
            | "right"
            | "up"
            | "down"
            | "home"
            | "end"
            | "pageup"
            | "pagedown"
            | "printscreen"
            | "capslock"
            | "numlock"
            | "scrolllock"
            | "backspace"
            | "delete"
            | "insert"
            | "pause"
            | "menu"
    )
}

fn canonical_key(k: &str) -> String {
    if k.len() > 16 {
        return String::new();
    }
    // No trim: a padded forged key (" tab ") is not the
    // Tab key; parse rejects padded segments and the
    // registry must not canonicalise them into a binding.
    match k.to_ascii_lowercase().as_str() {
        "tab" => "Tab".into(),
        "space" => "Space".into(),
        "enter" | "return" => "Enter".into(),
        "escape" | "esc" => "Escape".into(),
        "left" => "Left".into(),
        "right" => "Right".into(),
        "up" => "Up".into(),
        "down" => "Down".into(),
        "home" => "Home".into(),
        "end" => "End".into(),
        "pageup" => "PageUp".into(),
        "pagedown" => "PageDown".into(),
        "printscreen" => "PrintScreen".into(),
        "capslock" => "CapsLock".into(),
        "numlock" => "NumLock".into(),
        "scrolllock" => "ScrollLock".into(),
        "backspace" => "Backspace".into(),
        "delete" => "Delete".into(),
        "insert" => "Insert".into(),
        "pause" => "Pause".into(),
        "menu" => "Menu".into(),
        other if other.len() == 1 => other.to_ascii_uppercase(),
        other => {
            let mut c = other.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum WmAction {
    AltTabNext,
    AltTabPrev,
    SwitchWorkspace(usize),
    MoveWindowToWorkspace(usize),
    FocusDirection(Direction),
    Snap(SnapZone),
    ToggleMaximize,
    Minimize,
    ToggleFullscreen,
    ToggleFloating,
    SetLayout(LayoutKind),
    /// Always routed through a confirmation dialog; the
    /// registry itself never closes anything.
    CloseWindow,
    WorkspaceOverview,
    NewWorkspace,
}

impl WmAction {
    pub fn describe(&self) -> String {
        match self {
            WmAction::AltTabNext => "Alt-Tab switcher (next)".into(),
            WmAction::AltTabPrev => "Alt-Tab switcher (previous)".into(),
            WmAction::SwitchWorkspace(i) => format!("Switch to workspace {}", i.saturating_add(1)),
            WmAction::MoveWindowToWorkspace(i) => {
                format!("Move window to workspace {}", i.saturating_add(1))
            }
            WmAction::FocusDirection(d) => format!("Focus {d:?}"),
            WmAction::Snap(z) => format!("Snap: {}", z.label()),
            WmAction::ToggleMaximize => "Maximize / restore".into(),
            WmAction::Minimize => "Minimize".into(),
            WmAction::ToggleFullscreen => "Fullscreen".into(),
            WmAction::ToggleFloating => "Toggle floating".into(),
            WmAction::SetLayout(l) => format!("Layout: {}", l.label()),
            WmAction::CloseWindow => "Close window (asks first)".into(),
            WmAction::WorkspaceOverview => "Workspace overview".into(),
            WmAction::NewWorkspace => "New workspace".into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ShortcutRegistry {
    entries: Vec<(Chord, WmAction)>,
}

impl ShortcutRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register, refusing a chord that is already bound (the
    /// existing binding is named in the error).
    pub fn register(&mut self, chord: Chord, action: WmAction) -> Result<(), String> {
        let chord = chord.canonical();
        // A workspace index at/past the model cap can never
        // exist; installing it reports a live binding that can
        // never fire (proof21).
        if let WmAction::SwitchWorkspace(i) | WmAction::MoveWindowToWorkspace(i) = action {
            if i >= crate::model::MAX_WORKSPACES {
                return Err(format!("workspace index {i} is uncreatable"));
            }
        }
        if !chord.is_valid() {
            // Shape only: never embed the raw (possibly
            // secret/hostile) key in the error.
            return Err(format!(
                "invalid chord ({} modifier(s), key of {} char(s))",
                [chord.ctrl, chord.alt, chord.sup, chord.shift]
                    .iter()
                    .filter(|b| **b)
                    .count(),
                chord.key.chars().take(65).count()
            ));
        }
        // Stored chords are already canonical (register and
        // rebind canonicalise on entry), so compare directly
        // instead of allocating a canonical copy per entry.
        if let Some((_, existing)) = self.entries.iter().find(|(c, _)| *c == chord) {
            return Err(format!(
                "{} is already bound to {:?}",
                chord.format(),
                existing.describe()
            ));
        }
        if self.entries.len() >= MAX_SHORTCUTS {
            return Err(format!("shortcut limit ({MAX_SHORTCUTS}) reached"));
        }
        self.entries.push((chord, action));
        Ok(())
    }

    /// Rebind: replace any existing binding for the chord.
    /// An invalid chord (empty / modifier-only, as `register`
    /// refuses) or an uncreatable workspace action is refused
    /// visibly with `Err` and the previous bindings are left
    /// untouched: rebind must not become the back door that
    /// installs un-fireable bindings, nor silently drop the
    /// old binding while reporting nothing.
    pub fn rebind(&mut self, chord: Chord, action: WmAction) -> Result<(), String> {
        let chord = chord.canonical();
        if let WmAction::SwitchWorkspace(i) | WmAction::MoveWindowToWorkspace(i) = action {
            if i >= crate::model::MAX_WORKSPACES {
                return Err(format!("workspace index {i} is uncreatable"));
            }
        }
        if !chord.is_valid() {
            return Err(format!(
                "invalid chord ({} modifier(s), key of {} char(s))",
                [chord.ctrl, chord.alt, chord.sup, chord.shift]
                    .iter()
                    .filter(|b| **b)
                    .count(),
                chord.key.chars().take(65).count()
            ));
        }
        if self.entries.len() >= MAX_SHORTCUTS && !self.entries.iter().any(|(c, _)| *c == chord) {
            return Err(format!("shortcut limit ({MAX_SHORTCUTS}) reached"));
        }
        self.entries.retain(|(c, _)| *c != chord);
        self.entries.push((chord, action));
        Ok(())
    }

    pub fn unregister(&mut self, chord: &Chord) -> bool {
        let chord = chord.canonical();
        let before = self.entries.len();
        self.entries.retain(|(c, _)| *c != chord);
        self.entries.len() != before
    }

    pub fn lookup(&self, chord: &Chord) -> Option<&WmAction> {
        let chord = chord.canonical();
        self.entries
            .iter()
            .find(|(c, _)| *c == chord)
            .map(|(_, a)| a)
    }

    pub fn entries(&self) -> &[(Chord, WmAction)] {
        &self.entries
    }

    pub fn defaults() -> ShortcutRegistry {
        let mut r = ShortcutRegistry::new();
        let mut add = |chord: Chord, action: WmAction| {
            r.register(chord, action)
                .expect("default keymap has no conflicts");
        };
        add(Chord::alt("Tab"), WmAction::AltTabNext);
        add(
            Chord {
                alt: true,
                shift: true,
                ..Chord::new("Tab")
            },
            WmAction::AltTabPrev,
        );
        for i in 0..9 {
            add(
                Chord::sup(&(i + 1).to_string()),
                WmAction::SwitchWorkspace(i),
            );
            add(
                Chord::sup_shift(&(i + 1).to_string()),
                WmAction::MoveWindowToWorkspace(i),
            );
        }
        add(Chord::sup("H"), WmAction::FocusDirection(Direction::Left));
        add(Chord::sup("L"), WmAction::FocusDirection(Direction::Right));
        add(Chord::sup("K"), WmAction::FocusDirection(Direction::Up));
        add(Chord::sup("J"), WmAction::FocusDirection(Direction::Down));
        add(Chord::sup("Left"), WmAction::Snap(SnapZone::LeftHalf));
        add(Chord::sup("Right"), WmAction::Snap(SnapZone::RightHalf));
        add(Chord::sup("Up"), WmAction::ToggleMaximize);
        add(Chord::sup("Down"), WmAction::Minimize);
        add(Chord::sup("F"), WmAction::ToggleFullscreen);
        add(Chord::sup("Space"), WmAction::ToggleFloating);
        add(Chord::sup("Q"), WmAction::CloseWindow);
        add(Chord::sup("Tab"), WmAction::WorkspaceOverview);
        add(Chord::sup("N"), WmAction::NewWorkspace);
        add(
            Chord {
                sup: true,
                ctrl: true,
                ..Chord::new("1")
            },
            WmAction::SetLayout(LayoutKind::Bsp),
        );
        add(
            Chord {
                sup: true,
                ctrl: true,
                ..Chord::new("2")
            },
            WmAction::SetLayout(LayoutKind::Grid),
        );
        add(
            Chord {
                sup: true,
                ctrl: true,
                ..Chord::new("3")
            },
            WmAction::SetLayout(LayoutKind::MasterStack),
        );
        add(
            Chord {
                sup: true,
                ctrl: true,
                ..Chord::new("4")
            },
            WmAction::SetLayout(LayoutKind::Floating),
        );
        r
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_noncanonical_chord_conflict_and_modifier_key_refused() {
        let mut r = ShortcutRegistry::new();
        let forged = Chord {
            ctrl: false,
            alt: true,
            shift: false,
            sup: false,
            key: "tab".into(),
        };
        r.register(forged, WmAction::AltTabNext).unwrap();
        assert!(r.register(Chord::alt("Tab"), WmAction::AltTabPrev).is_err());
        assert_eq!(
            r.lookup(&Chord::alt("TAB")).map(|a| format!("{a:?}")),
            Some("AltTabNext".into())
        );
        assert!(Chord::parse("Super++").is_err());
        assert!(Chord::parse("Alt+").is_err());
        assert!(Chord::parse("Super").is_err());
    }
    use super::*;

    #[test]
    fn chord_parse_format_roundtrip() {
        for s in [
            "Alt+Tab",
            "Super+Shift+1",
            "Ctrl+Alt+T",
            "Super+Space",
            "Super+H",
        ] {
            assert_eq!(Chord::parse(s).unwrap().format(), s);
        }
        // Aliases/case are not the writer grammar (proof170).
        assert!(Chord::parse("win+left").is_err());
        assert!(Chord::parse("meta+esc").is_err());
        assert!(Chord::parse("Hyper+X").is_err());
        assert!(Chord::parse("").is_err());
    }

    #[test]
    fn registry_conflicts_and_defaults() {
        let mut r = ShortcutRegistry::defaults();
        assert_eq!(r.lookup(&Chord::alt("Tab")), Some(&WmAction::AltTabNext));
        assert_eq!(
            r.lookup(&Chord::sup("3")),
            Some(&WmAction::SwitchWorkspace(2))
        );
        assert_eq!(
            r.lookup(&Chord::sup_shift("3")),
            Some(&WmAction::MoveWindowToWorkspace(2))
        );
        // Duplicate registration is refused and names the holder.
        let err = r
            .register(Chord::alt("Tab"), WmAction::Minimize)
            .unwrap_err();
        assert!(err.contains("Alt+Tab"), "{err}");
        // Rebind replaces; unregister removes.
        r.rebind(Chord::alt("Tab"), WmAction::WorkspaceOverview)
            .unwrap();
        assert_eq!(
            r.lookup(&Chord::alt("Tab")),
            Some(&WmAction::WorkspaceOverview)
        );
        assert!(r.unregister(&Chord::alt("Tab")));
        assert!(r.lookup(&Chord::alt("Tab")).is_none());
        // Every default chord is unique (register would have
        // panicked otherwise) and described.
        assert!(r.entries().len() > 30);
        for (_, a) in r.entries() {
            assert!(!a.describe().is_empty());
        }
    }
    #[test]
    fn proof62_chord_rejects_dup_empty_modifier_key_and_hostile_key() {
        for bad in [
            "Ctrl+Ctrl+T",
            "Ctrl++T",
            "+T",
            "Ctrl+",
            "Ctrl+Alt",
            "Alt",
            "Ctrl+\u{202e}evil",
            "Ctrl+a b",
            "Ctrl+\u{7}",
            "Ctrl+Super",
            "Win+Meta+T",
            "Ctrl+Control+T",
        ] {
            assert!(Chord::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Chord::parse(&format!("Ctrl+{}", "x".repeat(100))).is_err());
    }

    #[test]
    fn proof123_chord_no_padded_or_fabricated_keys() {
        for bad in [
            " Ctrl+T",
            "Ctrl +T",
            "Ctrl+ T",
            "Ctrl+T ",
            "Ctrl\t+T",
            "Ctrl+Banana",
            "Ctrl+F0",
            "Ctrl+F25",
            "Ctrl+F01",
            "Ctrl+00",
            "Ctrl+01",
            "Ctrl+123",
            "Ctrl+Ctrlx",
            "Ctrl+PageupX",
        ] {
            assert!(Chord::parse(bad).is_err(), "{bad:?}");
        }
        // Real named/function keys canonicalize (pins).
        assert_eq!(Chord::parse("Ctrl+PageUp").unwrap().key, "PageUp");
        assert!(Chord::parse("ctrl+pagedown").is_err()); // proof170
        assert_eq!(Chord::parse("Ctrl+F12").unwrap().key, "F12");
        assert_eq!(Chord::parse("Ctrl+Delete").unwrap().key, "Delete");
        assert_eq!(Chord::new("Banana").key, "");
        assert_eq!(Chord::new("\u{202e}").key, "");
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_chord_exact_writer_grammar() {
        for bad in [
            "win+Left",
            "Super+left",
            "ctrl+T",
            "Control+T",
            "Shift+Super+1",
            "Super+Shift+esc",
            "Ctrl+return",
            "Ctrl+f12",
            "Ctrl+t",
            "Alt+Shift+Tab ",
        ] {
            assert!(Chord::parse(bad).is_err(), "{bad:?}");
        }
        for ok in [
            "Ctrl+Alt+Super+Shift+T",
            "Alt+Shift+Tab",
            "Super+Shift+1",
            "Ctrl+F12",
            "Ctrl+Escape",
        ] {
            assert_eq!(Chord::parse(ok).unwrap().format(), ok);
        }
    }
}

#[cfg(test)]
mod proof9_tests {
    use super::*;
    #[test]
    fn proof9_rebind_refuses_invalid_chords_and_describe_saturates() {
        let mut r = ShortcutRegistry::new();
        assert!(r.rebind(Chord::new("Shift"), WmAction::Minimize).is_err());
        assert!(r.rebind(Chord::new(""), WmAction::Minimize).is_err());
        assert!(r.lookup(&Chord::new("Shift")).is_none());
        assert!(r.lookup(&Chord::new("")).is_none());
        assert!(r.entries().is_empty());
        // Valid rebind still replaces.
        r.rebind(Chord::sup("1"), WmAction::Minimize).unwrap();
        r.rebind(Chord::sup("1"), WmAction::ToggleMaximize).unwrap();
        assert_eq!(r.entries().len(), 1);
        assert!(!WmAction::SwitchWorkspace(usize::MAX).describe().is_empty());
        assert!(!WmAction::MoveWindowToWorkspace(usize::MAX)
            .describe()
            .is_empty());
    }
}

#[cfg(test)]
mod proof11_tests {
    use super::*;
    #[test]
    fn proof11_chord_duplicate_modifiers_and_junk_keys_refused() {
        assert!(Chord::parse("Ctrl+Alt+T").is_ok());
        for bad in [
            "Ctrl+Ctrl+T",
            "Super+Win+T",
            "Ctrl+Control+T",
            "Ctrl+\u{1}",
            "Ctrl+My Key",
            "Ctrl+F999999",
            "Ctrl+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(Chord::parse(bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof12_tests {
    use super::*;

    #[test]
    fn proof12_chord_multibyte_key_refused_not_panic() {
        assert!(Chord::parse("Ctrl+\u{e9}").is_err());
        assert!(Chord::parse("Ctrl+\u{1f600}").is_err());
        assert!(
            Chord::parse("Ctrl+F01").is_err(),
            "non-canonical F01 accepted"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_registry_refuses_unparseable_keys() {
        let mut r = ShortcutRegistry::new();
        assert!(r.register(Chord::new("F99"), WmAction::Minimize).is_err());
        assert!(r.register(Chord::new("a b"), WmAction::Minimize).is_err());
        assert!(r.register(Chord::new("+"), WmAction::Minimize).is_err());
        assert!(r.rebind(Chord::new("F99"), WmAction::Minimize).is_err());
        assert!(r.entries().is_empty(), "invalid chords installed");
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    #[test]
    fn proof21_registry_refuses_uncreatable_workspace_actions() {
        let mut r = ShortcutRegistry::new();
        assert!(r
            .register(Chord::sup("0"), WmAction::SwitchWorkspace(12))
            .is_err());
        assert!(r
            .register(Chord::sup("9"), WmAction::MoveWindowToWorkspace(usize::MAX))
            .is_err());
        assert!(r
            .rebind(Chord::sup("8"), WmAction::SwitchWorkspace(usize::MAX))
            .is_err());
        assert!(
            r.entries().is_empty(),
            "unfireable bindings installed: {:?}",
            r.entries()
        );
        assert!(r
            .register(Chord::sup("1"), WmAction::SwitchWorkspace(11))
            .is_ok());
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;
    #[test]
    fn huge_key_name_refused() {
        assert!(Chord::sup(&"x".repeat(100_000)).key.is_empty());
        assert_eq!(Chord::sup("Tab").key, "Tab");
    }
}

#[cfg(test)]
mod wm3_tests {
    use super::*;
    #[test]
    fn wm3_rebind_invalid_is_visible_and_keeps_old_binding() {
        let mut r = ShortcutRegistry::new();
        r.register(Chord::sup("Q"), WmAction::CloseWindow).unwrap();
        // Invalid chord / uncreatable action: Err, old state intact.
        assert!(r.rebind(Chord::new("Shift"), WmAction::Minimize).is_err());
        assert!(r
            .rebind(Chord::sup("Q"), WmAction::SwitchWorkspace(usize::MAX))
            .is_err());
        assert_eq!(r.lookup(&Chord::sup("Q")), Some(&WmAction::CloseWindow));
        assert_eq!(r.entries().len(), 1);
        r.rebind(Chord::sup("Q"), WmAction::Minimize).unwrap();
        assert_eq!(r.lookup(&Chord::sup("Q")), Some(&WmAction::Minimize));
    }
    #[test]
    fn wm3_format_and_register_error_never_echo_hostile_key() {
        let forged = Chord {
            ctrl: true,
            alt: false,
            shift: false,
            sup: false,
            key: "\u{1b}[31msecret\u{202e}+Alt".into(),
        };
        let shown = forged.format();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\u{202e}'),
            "{shown:?}"
        );
        assert!(!shown.contains("+Alt"), "forged modifier in {shown:?}");
        let mut r = ShortcutRegistry::new();
        let err = r.register(forged, WmAction::Minimize).unwrap_err();
        assert!(
            !err.contains("secret") && !err.contains('\u{1b}'),
            "{err:?}"
        );
        assert!(Chord::parse("Ctrl+\u{1b}secret").is_err());
        let err = Chord::parse("Bogus+secretkey").unwrap_err();
        assert!(!err.contains("secretkey"), "{err:?}");
        // Valid chords still format exactly.
        assert_eq!(Chord::alt("Tab").format(), "Alt+Tab");
    }
}

#[cfg(test)]
mod wm4_tests {
    use super::*;

    fn forged(ctrl: bool, alt: bool, key: &str) -> Chord {
        Chord {
            ctrl,
            alt,
            shift: false,
            sup: false,
            key: key.into(),
        }
    }

    #[test]
    fn wm4_format_canonicalises_valid_forged_keys_parseably() {
        // Non-canonical spellings format inside the exact
        // grammar parse accepts, and round-trip.
        for (key, want) in [
            ("tab", "Alt+Tab"),
            ("return", "Alt+Enter"),
            ("esc", "Alt+Escape"),
            ("f12", "Alt+F12"),
            ("a", "Alt+A"),
            ("pageup", "Alt+PageUp"),
        ] {
            let shown = forged(false, true, key).format();
            assert_eq!(shown, want, "{key}");
            assert_eq!(Chord::parse(&shown).unwrap().format(), shown);
        }
    }

    #[test]
    fn wm4_format_modifier_like_and_hostile_keys_are_safe() {
        // A modifier name as the key never forges a second
        // modifier segment, in any spelling.
        for key in ["Ctrl", "alt", "Shift", "Super", "+Alt", "Al+t", ""] {
            let shown = forged(true, false, key).format();
            assert_eq!(shown, "Ctrl+<invalid>", "{key:?}");
        }
        assert_eq!(forged(false, false, "Ctrl").format(), "<invalid>");
        // Control/format/whitespace/`+` never echo raw, and
        // the key segment is capped.
        let shown = forged(true, false, "a b\u{202e}\u{1b}+Alt").format();
        assert!(!shown.contains('\u{202e}') && !shown.contains('\u{1b}'));
        assert!(!shown.contains(' ') && !shown.contains("+Alt"), "{shown:?}");
        let shown = forged(false, true, &"x".repeat(500)).format();
        assert!(shown.chars().count() <= "Alt+".len() + 16, "{shown:?}");
        // Ordinary chords are unchanged.
        assert_eq!(Chord::alt("Tab").format(), "Alt+Tab");
        assert_eq!(Chord::sup_shift("1").format(), "Super+Shift+1");
    }
}

#[cfg(test)]
mod wm_depth_tests {
    use super::*;

    #[test]
    fn wm_depth_registry_cap_and_debug_redaction() {
        let mut r = ShortcutRegistry::new();
        // Fill with distinct valid chords: modifiers x keys.
        let keys: Vec<String> = (0..26)
            .map(|i| ((b'A' + i) as char).to_string())
            .chain((0..10).map(|i| i.to_string()))
            .chain((1..=24).map(|i| format!("F{i}")))
            .collect();
        let mut n = 0;
        'outer: for mask in 0..16u8 {
            for k in &keys {
                if n >= MAX_SHORTCUTS {
                    break 'outer;
                }
                r.register(
                    Chord {
                        ctrl: mask & 1 != 0,
                        alt: mask & 2 != 0,
                        sup: mask & 4 != 0,
                        shift: mask & 8 != 0,
                        key: k.clone(),
                    },
                    WmAction::NewWorkspace,
                )
                .unwrap();
                n += 1;
            }
        }
        assert_eq!(r.entries().len(), MAX_SHORTCUTS);
        // A new chord past the cap is refused; rebinding an
        // existing chord still works at the cap.
        let extra = Chord {
            ctrl: true,
            alt: true,
            sup: true,
            shift: true,
            key: "Menu".into(),
        };
        assert!(r.register(extra.clone(), WmAction::NewWorkspace).is_err());
        assert!(r.rebind(extra, WmAction::NewWorkspace).is_err());
        let existing = r.entries()[0].0.clone();
        assert!(r.rebind(existing, WmAction::CloseWindow).is_ok());
        assert_eq!(r.entries().len(), MAX_SHORTCUTS);
        // Debug never echoes a forged secret-shaped key, and
        // a padded forged key is not canonicalised into Tab.
        let forged = Chord {
            key: "hunter2-secret".into(),
            ..Chord::new("Tab")
        };
        assert!(!format!("{forged:?}").contains("hunter2"));
        let padded = Chord {
            alt: true,
            key: " tab ".into(),
            ..Chord::new("Tab")
        };
        let mut r2 = ShortcutRegistry::defaults();
        assert!(r2.lookup(&padded).is_none());
        assert!(r2.register(padded, WmAction::NewWorkspace).is_err());
    }
}
