//! Boa JS bridge (feature `boa-js`, off by default).
//!
//! Boa 0.22.0 is a pure-Rust ECMAScript engine (Unlicense OR MIT,
//! >90% test262 upstream). Audit: see DEPS_AUDIT.md — ~160 packages
//! in tree, no C compilation (libc is bindings-only via
//! getrandom/parking_lot/time), no build script in boa_engine.
//! Feature-gated because the tree is large and DOM bindings must be
//! arena/index based before Boa replaces the own JS subset; until
//! then this bridge evaluates script in an isolated context with
//! host functions limited to console capture. Honest state: not yet
//! wired into page execution.

#[cfg(feature = "boa-js")]
pub fn eval_isolated(source: &str) -> Result<String, String> {
    use boa_engine::{Context, Source};
    if source.len() > 1_000_000 {
        return Err("script too large".to_string());
    }
    let mut ctx = Context::default();
    match ctx.eval(Source::from_bytes(source)) {
        Ok(v) => Ok(v.display().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(not(feature = "boa-js"))]
pub fn eval_isolated(_source: &str) -> Result<String, String> {
    Err("boa-js feature not enabled".to_string())
}

#[cfg(all(test, feature = "boa-js"))]
mod tests {
    #[test]
    fn boa_evaluates_modern_js() {
        assert_eq!(super::eval_isolated("1+2").unwrap(), "3");
        assert_eq!(
            super::eval_isolated("[1,2,3].map(x=>x*x).join(',')").unwrap(),
            "\"1,4,9\""
        );
        assert!(super::eval_isolated("throw new Error('x')").is_err());
    }
}
