//! Browser UI system (unified Crabby naming standard).
//!
//! Modules are named by region, like every app:
//! `theme` (tokens), `chrome` (whole-window layout),
//! `sidebar` (vertical tab rail), `command_bar` (floating
//! pill), `damage` (regions/layers/pacing). Shared names
//! (`AppChrome`-class concepts) keep their shared meaning;
//! Browser types are prefixed (`BrowserTokens`). One owner
//! (chief/Browser lane); no shared suite-ui/render files are
//! touched by this overhaul.

pub mod chrome;
pub mod command_bar;
pub mod damage;
pub mod sidebar;
pub mod theme;
