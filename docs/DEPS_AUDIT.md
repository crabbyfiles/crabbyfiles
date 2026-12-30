# Optional browser-engine dependency audit (Boa / html5ever)

Date: 2026-12-29. Implements ADR 0002 for the two optional,
off-by-default direct dependencies of `crates/crabby-browser`:

| Crate | Exact pin | Feature | Why |
|---|---|---|---|
| `boa_engine` | `=0.22.0` | `boa-js` | Pure-Rust ECMAScript engine; DOM-arena bindings land before it replaces the own JS subset interpreter. `default-features = false`. |
| `html5ever` | `=0.40.1` | `html5ever-parser` | WHATWG HTML parser (Servo project, MIT/Apache-2.0); off until corpus diffing against the own parser. |

Neither feature is in the default build, so neither tree is in
the shipped binaries today. They are in `Cargo.lock` because
Cargo resolves optional dependencies into the lockfile, which is
why the CI allowlist (`packaging/check-dependencies.py` parity)
names every package below at its exact version: enabling a
feature must not silently widen the tree past this inventory.

Honest limits, owed before either feature becomes default:
per-crate license/`links`/native-code verification of the full
transitive tree (the 2026-12-16 inventory in
`docs/DEPENDENCY_AUDIT.md` covers only the then-62-crate shipped
tree), `cargo audit` on the enabled-feature tree, and a
duplicate-version pass (`syn` and `hashbrown` each appear at two
versions once this tree is included). Known FFI-declaration
crates in the tree (`windows-link`, `r-efi`, `redox_syscall`,
`getrandom`'s platform backends) declare OS interfaces in Rust;
whether any of them is actually built for a shipped target must
be confirmed with `cargo tree --target all` at enable time, not
assumed here.

## Inventory added by these two features (135 packages: 2 direct + 133 transitive)

| Crate | Version |
|---|---|
| `aligned-vec` | 0.6.4 |
| `allocator-api2` | 0.2.22 |
| `arrayvec` | 0.7.9 |
| `async-channel` | 2.5.0 |
| `bitflags` | 2.13.2 |
| `boa_ast` | 0.22.0 |
| `boa_engine` | 0.22.0 |
| `boa_gc` | 0.22.0 |
| `boa_interner` | 0.22.0 |
| `boa_macros` | 0.22.0 |
| `boa_parser` | 0.22.0 |
| `boa_string` | 0.22.0 |
| `bytemuck` | 1.25.2 |
| `bytemuck_derive` | 1.12.1 |
| `concurrent-queue` | 2.5.0 |
| `cow-utils` | 0.1.3 |
| `crossbeam-utils` | 0.8.23 |
| `dashmap` | 6.2.1 |
| `deranged` | 0.5.9 |
| `displaydoc` | 0.2.7 |
| `dynify` | 0.1.2 |
| `dynify-macros` | 0.1.2 |
| `either` | 1.19.0 |
| `equator` | 0.4.2 |
| `equator-macro` | 0.4.2 |
| `equivalent` | 1.0.3 |
| `event-listener` | 5.4.2 |
| `event-listener-strategy` | 0.5.4 |
| `fast-float2` | 0.2.4 |
| `fastrand` | 2.5.0 |
| `fixedbitset` | 0.5.9 |
| `foldhash` | 0.2.0 |
| `futures-concurrency` | 7.7.1 |
| `futures-core` | 0.3.34 |
| `futures-io` | 0.3.34 |
| `futures-lite` | 2.7.0 |
| `getrandom` | 0.4.4 |
| `hashbrown` | 0.14.5 |
| `hashbrown` | 0.17.2 |
| `heck` | 0.5.0 |
| `html5ever` | 0.40.1 |
| `icu_collections` | 2.3.0 |
| `icu_locale_core` | 2.4.0 |
| `icu_normalizer` | 2.3.0 |
| `icu_normalizer_data` | 2.3.0 |
| `icu_properties` | 2.3.0 |
| `icu_properties_data` | 2.3.0 |
| `icu_provider` | 2.4.0 |
| `indexmap` | 2.15.0 |
| `intrusive-collections` | 0.10.3 |
| `itertools` | 0.15.0 |
| `itoa` | 1.0.19 |
| `litemap` | 0.8.3 |
| `lock_api` | 0.4.14 |
| `log` | 0.4.35 |
| `markup5ever` | 0.40.0 |
| `memchr` | 2.8.4 |
| `new_debug_unreachable` | 1.0.6 |
| `num-bigint` | 0.5.1 |
| `num-conv` | 0.2.2 |
| `num-integer` | 0.1.47 |
| `num_enum` | 0.7.6 |
| `num_enum_derive` | 0.7.6 |
| `num_threads` | 0.1.8 |
| `once_cell` | 1.21.4 |
| `oneshot` | 0.2.1 |
| `parking` | 2.2.1 |
| `parking_lot` | 0.12.5 |
| `parking_lot_core` | 0.9.12 |
| `pastey` | 0.2.4 |
| `phf` | 0.14.0 |
| `phf_codegen` | 0.14.0 |
| `phf_generator` | 0.14.0 |
| `phf_macros` | 0.14.0 |
| `phf_shared` | 0.14.0 |
| `pin-project` | 1.2.0 |
| `pin-project-internal` | 1.2.0 |
| `pin-project-lite` | 0.2.19 |
| `portable-atomic` | 1.15.0 |
| `potential_utf` | 0.1.6 |
| `powerfmt` | 0.2.1 |
| `precomputed-hash` | 0.1.1 |
| `proc-macro-crate` | 3.5.0 |
| `r-efi` | 7.2.0 |
| `rand` | 0.10.5 |
| `redox_syscall` | 0.5.18 |
| `regress` | 0.12.0 |
| `rustc-hash` | 2.1.5 |
| `rustversion` | 1.0.23 |
| `ryu-js` | 1.0.4 |
| `scopeguard` | 1.2.0 |
| `serde` | 1.0.230 |
| `serde_core` | 1.0.230 |
| `serde_derive` | 1.0.230 |
| `serde_json` | 1.0.157 |
| `siphasher` | 1.0.6 |
| `small_btree` | 0.1.0 |
| `smallvec` | 1.16.7 |
| `stable_deref_trait` | 1.2.1 |
| `static_assertions` | 1.1.0 |
| `string_cache` | 0.11.0 |
| `string_cache_codegen` | 0.11.2 |
| `strum` | 0.28.0 |
| `strum_macros` | 0.28.0 |
| `syn` | 3.0.10 |
| `synstructure` | 0.14.0 |
| `tag_ptr` | 0.1.0 |
| `tap` | 1.0.1 |
| `tendril` | 0.5.1 |
| `thin-vec` | 0.2.21 |
| `thiserror` | 2.0.24 |
| `thiserror-impl` | 2.0.24 |
| `time` | 0.3.55 |
| `time-core` | 0.1.9 |
| `time-macros` | 0.2.32 |
| `tinystr` | 0.8.5 |
| `toml_datetime` | 1.1.3+spec-1.1.0 |
| `toml_edit` | 0.25.22+spec-1.1.0 |
| `toml_parser` | 1.1.7+spec-1.1.0 |
| `utf16_iter` | 1.1.0 |
| `utf8_iter` | 1.1.0 |
| `utf_types` | 1.0.0 |
| `web_atoms` | 0.3.0 |
| `windows-link` | 0.2.1 |
| `winnow` | 1.0.5 |
| `write16` | 1.0.0 |
| `writeable` | 0.6.4 |
| `yoke` | 0.8.4 |
| `yoke-derive` | 0.8.4 |
| `zerofrom` | 0.1.8 |
| `zerofrom-derive` | 0.1.8 |
| `zerotrie` | 0.2.5 |
| `zerovec` | 0.11.9 |
| `zerovec-derive` | 0.11.7 |
| `zmij` | 1.0.23 |

## Evaluation notes (consolidated 2026-12-29)

These notes previously lived in `crates/crabby-browser/DEPS_AUDIT.md`,
which is now a pointer to this file so the audit has one source of
truth. Default build: zero external deps in `crabby-browser` itself
(the workspace's shipped external tree is the crypto set in
`docs/DEPENDENCY_AUDIT.md`).

- Boa: `boa_engine =0.22.0`, `default-features = false`, fetched
  from crates.io; scratch compile verified 2026-12-25 (eval 1+2=3).
  License Unlicense OR MIT. No `cc`/cmake build scripts found in
  the `boa_*` crates at evaluation time; the full transitive tree
  still owes the enable-time verification above. Integrated
  feature-gated as `boa-js` (off by default); page-script wiring
  status is tracked with the Browser engine, not claimed here.
- html5ever: `=0.40.1` integrated feature-gated
  (`html5ever-parser`, off by default) with an own TreeSink into
  the DOM arena. Direct tree at adoption: markup5ever, tendril,
  web-atoms, memchr, log — all pure Rust, MIT/Apache-2.0, no
  native build scripts in the crates checked at adoption; full
  transitive verification still owed as above.
- Candidates evaluated but **not** integrated: cssparser/selectors/
  stylo (MPL-2.0, file-level copyleft — keep unmodified if ever
  adopted), taffy (MIT), parley (MIT/Apache, not yet fetched/
  audited). Own HTML/CSS/layout remain the default; adopt one at
  a time behind features with corpus diffing.
- Transitive-C traps to exclude: ring/aws-lc, dav1d,
  flate2-zlib, SQLite, fontconfig, FFmpeg.
