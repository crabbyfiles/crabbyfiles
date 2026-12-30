//! Foundation types for CrabbyFiles: geometry, color, crypto, TLS.
//!
//! Shared by the renderer, text engine, UI engine, and application
//! layers. [`audit`] is the persistent hash-chained audit log every
//! agent surface can adopt (docs/AGENT_AUDIT_PERSISTENCE.md). Pure Rust throughout: our own engine code plus, since
//! ADR 0002, audited pure-Rust crypto crates behind the internal
//! APIs in [`crypto`], [`aes`], and [`verify`] (no C, no
//! frameworks; see docs/DEPENDENCY_AUDIT.md).

pub mod aes;
pub mod audit;
pub mod checksum;
pub mod color;
pub mod config;
pub mod crypto;
pub mod display;
pub mod fs;
pub mod geometry;
pub mod i18n;
pub mod p256;
pub mod text;
pub mod time;
pub mod tls;
pub mod tls_client;
pub mod verify;

pub use color::Color;
pub use config::{Config, ConfigError, Value as ConfigValue, MAX_DEPTH as CONFIG_MAX_DEPTH};
pub use display::{env_scale_override, parse_scale_override, ScaleFactor};
pub use geometry::{Point, Rect, Size};
pub use i18n::{
    format_compact, format_date, format_date_long, format_integer, format_number, format_percent,
    has_date_names, has_weekday_names, is_rtl_language, month_name_short, plural_category,
    weekday_name_short, Date, Direction, Locale, MessageCatalog, PluralCategory,
};
