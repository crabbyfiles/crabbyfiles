# Browser dependency audit (2026-12-25 flagship pass)
Current: zero external deps in crabby-browser; workspace external = rustls+rustls-rustcrypto, RustCrypto (sha2/sha1/hmac/hkdf/aes-gcm/chacha20poly1305/blake2/argon2/x25519-dalek), all pure Rust.
## Boa evaluation (scratch, not yet integrated)
boa_engine =0.22.0 default-features=false fetched from crates.io; cargo tree = ~160 unique packages incl. ICU4X data, dashmap, futures-lite, libc (bindings crate, no C code compiled), proc-macros. No cc/cmake build scripts found in boa_* crates. License Unlicense OR MIT. Compile in this VM exceeded 15min under shared load (timeout, not failure) and /tmp 512MiB filled — integration must be feature-gated, build-time budgeted, and DOM bindings arena/index based before replacing own JS subset (26k lines, deeply wired). Do not claim Boa integrated until tests pass.
## Candidates next (justify+pin+audit each)
html5ever (MIT/Apache), cssparser/selectors/stylo (MPL-2.0 — file-level copyleft, keep unmodified), taffy (MIT), parley (MIT/Apache). Transitive-C traps: ring/aws-lc, dav1d, flate2-zlib, SQLite, fontconfig, FFmpeg — exclude.
