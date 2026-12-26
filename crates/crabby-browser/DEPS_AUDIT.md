# Browser dependency audit (2026-12-25 flagship pass)
Current: zero external deps in crabby-browser; workspace external = rustls+rustls-rustcrypto, RustCrypto (sha2/sha1/hmac/hkdf/aes-gcm/chacha20poly1305/blake2/argon2/x25519-dalek), all pure Rust.
## Boa evaluation (scratch, not yet integrated)
boa_engine =0.22.0 default-features=false fetched from crates.io; cargo tree = ~160 unique packages incl. ICU4X data, dashmap, futures-lite, libc (bindings crate, no C code compiled), proc-macros. No cc/cmake build scripts found in boa_* crates. License Unlicense OR MIT. Scratch compile verified 2026-12-25: boa_engine 0.22.0 default-features=false builds+runs (eval 1+2=3) in 3m28s with CARGO_TARGET_DIR under ~/.cache (never /tmp). Integrated feature-gated as `boa-js` (off by default) behind src/boa_bridge.rs isolated eval; DOM arena/index bindings land before Boa replaces own JS subset (deeply wired) in page execution. Do not claim page JS runs on Boa yet.
## Candidates next (justify+pin+audit each)
html5ever (MIT/Apache), cssparser/selectors/stylo (MPL-2.0 — file-level copyleft, keep unmodified), taffy (MIT), parley (MIT/Apache). Transitive-C traps: ring/aws-lc, dav1d, flate2-zlib, SQLite, fontconfig, FFmpeg — exclude.

## html5ever / cssparser / taffy audit (2026-12-25)
Cached crates inspected: html5ever 0.40.1 + markup5ever 0.40.0 + tendril 0.5.1 (MIT/Apache-2.0, Servo), cssparser 0.38.0 (MPL-2.0, file-level copyleft — keep unmodified, selectors/stylo same), taffy 0.17.0 (MIT). All pure Rust, no native build scripts in the crates themselves. Not yet integrated: own HTML/CSS/layout are deeply wired; adopt one at a time behind features with corpus diffing, html5ever first. Parley not yet fetched/audited.

## 2026-12-26 adoption
Boa wired to page scripts via arena DOM (feature boa-js). html5ever =0.40.1 integrated feature-gated (html5ever-parser) with own TreeSink into arena; deps markup5ever/tendril/web-atoms/memchr/log, all pure Rust MIT/Apache, no native build scripts in tree checked at adoption. Default build unchanged (zero external deps in crabby-browser).
