//! Pure-Rust byte/text web-platform primitives behind the JS
//! globals in [`crate::js`]: WHATWG base64 (`atob`/`btoa`),
//! the Encoding Standard subset (`TextEncoder`/`TextDecoder`),
//! typed-array/DataView element conversion, `Blob` type and
//! slice rules, `DOMException` legacy codes, and UUIDv4
//! formatting for `crypto`.
//!
//! This module is deliberately value-free: it works on bytes
//! and strings only, so every rule here is unit-testable
//! without the interpreter. The JS wiring (constructors,
//! prototypes-by-marker, promises) lives in `js.rs`.
//!
//! Honest limits: encodings are UTF-8, UTF-16LE/BE and
//! windows-1252 (the labels real pages use with
//! `TextDecoder`); other Encoding Standard labels (Shift_JIS,
//! GBK, ISO-2022-JP, ...) are refused with a `RangeError` at
//! the JS layer rather than decoded wrongly. `TextEncoder`
//! is UTF-8 only, per spec. Random bytes come from the OS
//! (`/dev/urandom`) where available; the fallback is a
//! time/pid-seeded xorshift and is labeled as such in docs,
//! never claimed as cryptographic on platforms without an OS
//! source reachable from std.

/// Cap for one byte-API allocation (typed array, buffer,
/// blob, base64 result). Pages asking for more get a
/// `RangeError` instead of an OOM, matching the interpreter's
/// other caps.
pub const MAX_WEBAPI_BYTES: usize = 16 * 1024 * 1024;

/// `crypto.getRandomValues` quota from WebCrypto.
pub const MAX_RANDOM_VALUES_BYTES: usize = 65_536;

// ------------------------------------------------------------ base64

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648 section 4).
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_value(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some((byte - b'A') as u32),
        b'a'..=b'z' => Some((byte - b'a' + 26) as u32),
        b'0'..=b'9' => Some((byte - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// WHATWG "forgiving-base64 decode": ASCII whitespace is
/// stripped, up to two trailing `=` are dropped when the
/// length is a multiple of four, a remainder of one is an
/// error, and any non-alphabet byte (including the URL-safe
/// `-`/`_`) is an error.
pub fn base64_decode_forgiving(input: &str) -> Result<Vec<u8>, String> {
    // Collect with the cap enforced as we go: checking only
    // after collecting copied the whole (possibly far
    // over-cap) input first. Whitespace does not count
    // toward the cap, matching the post-collect check this
    // replaces.
    let cap = MAX_WEBAPI_BYTES / 3 * 4 + 4;
    let mut data: Vec<u8> = Vec::with_capacity(input.len().min(cap));
    for byte in input.bytes() {
        if matches!(byte, b'\t' | b'\n' | 0x0c | b'\r' | b' ') {
            continue;
        }
        data.push(byte);
        // +2: up to two trailing '=' are stripped below
        // before the cap is judged, as before.
        if data.len() > cap + 2 {
            return Err("the string to be decoded exceeds the Crabby size cap".into());
        }
    }
    if data.len() % 4 == 0 {
        let mut stripped = 0;
        while stripped < 2 && data.last() == Some(&b'=') {
            data.pop();
            stripped += 1;
        }
    }
    if data.len() % 4 == 1 {
        return Err("the string to be decoded is not correctly encoded".into());
    }
    if data.len() > cap {
        return Err("the string to be decoded exceeds the Crabby size cap".into());
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for &byte in &data {
        let value = b64_value(byte)
            .ok_or_else(|| "the string to be decoded is not correctly encoded".to_string())?;
        acc = (acc << 6) | value;
        acc_bits += 6;
        if acc_bits >= 8 {
            acc_bits -= 8;
            out.push((acc >> acc_bits) as u8);
        }
    }
    Ok(out)
}

/// `btoa`: the input is a binary (Latin-1) string; any code
/// point above U+00FF is an `InvalidCharacterError`.
pub fn btoa(input: &str) -> Result<String, String> {
    // Enforce the result cap before allocating: the
    // encoded form is 4/3 the character count, and
    // preallocating for an over-cap input (even one whose
    // first character is invalid) was unbounded work.
    let chars = input.chars().count();
    if chars.div_ceil(3) * 4 > MAX_WEBAPI_BYTES {
        return Err("the string to be encoded exceeds the Crabby size cap".into());
    }
    let mut bytes = Vec::with_capacity(chars);
    for ch in input.chars() {
        let code = ch as u32;
        if code > 0xff {
            return Err(
                "the string to be encoded contains characters outside of the Latin1 range".into(),
            );
        }
        bytes.push(code as u8);
    }
    Ok(base64_encode(&bytes))
}

/// `atob`: forgiving-base64 decode to a binary (Latin-1)
/// string, one char per byte.
pub fn atob(input: &str) -> Result<String, String> {
    Ok(base64_decode_forgiving(input)?
        .into_iter()
        .map(|b| b as char)
        .collect())
}

// ------------------------------------------------------------ encoding

/// The `TextDecoder` encodings this slice implements.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Encoding {
    Utf8,
    Utf16Le,
    Utf16Be,
    Windows1252,
}

impl Encoding {
    /// Canonical Encoding Standard name.
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Utf8 => "utf-8",
            Encoding::Utf16Le => "utf-16le",
            Encoding::Utf16Be => "utf-16be",
            Encoding::Windows1252 => "windows-1252",
        }
    }

    /// Resolve an Encoding Standard label (trimmed,
    /// case-insensitive). `None` for labels outside this
    /// slice, which the JS layer turns into a `RangeError`
    /// exactly like an unknown label.
    pub fn from_label(label: &str) -> Option<Encoding> {
        let label = label
            .trim_matches(|c: char| matches!(c, '\t' | '\n' | '\x0c' | '\r' | ' '))
            .to_ascii_lowercase();
        Some(match label.as_str() {
            "unicode-1-1-utf-8" | "unicode11utf8" | "unicode20utf8" | "utf-8" | "utf8"
            | "x-unicode20utf8" => Encoding::Utf8,
            "csunicode" | "iso-10646-ucs-2" | "ucs-2" | "unicode" | "unicodefeff" | "utf-16"
            | "utf-16le" => Encoding::Utf16Le,
            "unicodefffe" | "utf-16be" => Encoding::Utf16Be,
            // The Encoding Standard maps the whole iso-8859-1 /
            // us-ascii label family to windows-1252.
            "ansi_x3.4-1968" | "ascii" | "cp1252" | "cp819" | "csisolatin1" | "ibm819"
            | "iso-8859-1" | "iso8859-1" | "iso88591" | "iso_8859-1" | "iso_8859-1:1987" | "l1"
            | "latin1" | "us-ascii" | "windows-1252" | "x-cp1252" => Encoding::Windows1252,
            _ => return None,
        })
    }

    fn bom(self) -> &'static [u8] {
        match self {
            Encoding::Utf8 => &[0xef, 0xbb, 0xbf],
            Encoding::Utf16Le => &[0xff, 0xfe],
            Encoding::Utf16Be => &[0xfe, 0xff],
            Encoding::Windows1252 => &[],
        }
    }
}

/// windows-1252 byte to code point for the 0x80..=0x9f range
/// (the rest is Latin-1 identity). Undefined slots map to the
/// C1 control itself, per the Encoding Standard index.
const WINDOWS_1252_HIGH: [u32; 32] = [
    0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039,
    0x0152, 0x008d, 0x017d, 0x008f, 0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
    0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x009d, 0x017e, 0x0178,
];

pub fn decode_windows_1252(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            let code = if (0x80..=0x9f).contains(&b) {
                WINDOWS_1252_HIGH[(b - 0x80) as usize]
            } else {
                b as u32
            };
            char::from_u32(code).unwrap_or('\u{fffd}')
        })
        .collect()
}

fn decode_utf16(bytes: &[u8], little_endian: bool, fatal: bool) -> Result<String, String> {
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len() / 2);
    let mut chunks = bytes.chunks_exact(2);
    for pair in &mut chunks {
        units.push(if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        });
    }
    let odd_tail = !chunks.remainder().is_empty();
    if fatal {
        // char::decode_utf16 reports unpaired surrogates; a
        // trailing odd byte is a truncated code unit.
        let mut out = String::new();
        for unit in char::decode_utf16(units.into_iter()) {
            match unit {
                Ok(ch) => out.push(ch),
                Err(_) => return Err("the encoded data was not valid utf-16".into()),
            }
        }
        if odd_tail {
            return Err("the encoded data was not valid utf-16".into());
        }
        Ok(out)
    } else {
        let mut out = String::from_utf16_lossy(&units);
        if odd_tail {
            out.push('\u{fffd}');
        }
        Ok(out)
    }
}

/// Decode `bytes` with `encoding`. A leading BOM matching the
/// encoding is removed unless `ignore_bom` is set (then it
/// decodes to U+FEFF). `fatal` turns invalid sequences into
/// an error instead of U+FFFD replacement.
pub fn decode_bytes(
    encoding: Encoding,
    bytes: &[u8],
    fatal: bool,
    ignore_bom: bool,
) -> Result<String, String> {
    let bom = encoding.bom();
    let bytes = if !ignore_bom && !bom.is_empty() && bytes.starts_with(bom) {
        &bytes[bom.len()..]
    } else {
        bytes
    };
    match encoding {
        Encoding::Utf8 => {
            if fatal {
                std::str::from_utf8(bytes)
                    .map(|s| s.to_string())
                    .map_err(|_| "the encoded data was not valid utf-8".to_string())
            } else {
                Ok(String::from_utf8_lossy(bytes).into_owned())
            }
        }
        Encoding::Utf16Le => decode_utf16(bytes, true, fatal),
        Encoding::Utf16Be => decode_utf16(bytes, false, fatal),
        Encoding::Windows1252 => Ok(decode_windows_1252(bytes)),
    }
}

/// For streaming `TextDecoder.decode(..., {stream: true})`:
/// how many leading bytes of `bytes` form complete sequences
/// that can be decoded now, holding back a truncated UTF-8
/// sequence, an odd UTF-16 byte, or a trailing UTF-16 high
/// surrogate whose pair may arrive in the next chunk.
pub fn complete_prefix_len(encoding: Encoding, bytes: &[u8]) -> usize {
    match encoding {
        Encoding::Windows1252 => bytes.len(),
        Encoding::Utf8 => match std::str::from_utf8(bytes) {
            Ok(_) => bytes.len(),
            Err(error) => {
                // valid_up_to is complete; if the error is a
                // genuinely invalid byte (error_len set) the
                // whole input is "complete" so the decoder
                // replaces/errors on it now instead of
                // buffering forever.
                if error.error_len().is_some() {
                    bytes.len()
                } else {
                    error.valid_up_to()
                }
            }
        },
        Encoding::Utf16Le | Encoding::Utf16Be => {
            let mut len = bytes.len() & !1;
            if len >= 2 {
                let pair = [bytes[len - 2], bytes[len - 1]];
                let unit = if encoding == Encoding::Utf16Le {
                    u16::from_le_bytes(pair)
                } else {
                    u16::from_be_bytes(pair)
                };
                if (0xd800..=0xdbff).contains(&unit) {
                    len -= 2;
                }
            }
            len
        }
    }
}

/// `TextEncoder.encodeInto`: write UTF-8 into `dest` without
/// splitting a code point; returns (code units read, bytes
/// written). JS strings here are Rust `String`s, so "code
/// units read" counts UTF-16 units like the spec.
pub fn encode_into(source: &str, dest: &mut [u8]) -> (usize, usize) {
    let mut read_units = 0usize;
    let mut written = 0usize;
    for ch in source.chars() {
        let need = ch.len_utf8();
        if written + need > dest.len() {
            break;
        }
        let mut buf = [0u8; 4];
        dest[written..written + need].copy_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        written += need;
        read_units += ch.len_utf16();
    }
    (read_units, written)
}

// ------------------------------------------------------------ typed arrays

/// The numeric typed-array element kinds (BigInt kinds are
/// out of the JS subset: no BigInt yet).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TypedKind {
    Int8,
    Uint8,
    Uint8Clamped,
    Int16,
    Uint16,
    Int32,
    Uint32,
    Float32,
    Float64,
}

impl TypedKind {
    pub const ALL: [TypedKind; 9] = [
        TypedKind::Int8,
        TypedKind::Uint8,
        TypedKind::Uint8Clamped,
        TypedKind::Int16,
        TypedKind::Uint16,
        TypedKind::Int32,
        TypedKind::Uint32,
        TypedKind::Float32,
        TypedKind::Float64,
    ];

    pub fn name(self) -> &'static str {
        match self {
            TypedKind::Int8 => "Int8Array",
            TypedKind::Uint8 => "Uint8Array",
            TypedKind::Uint8Clamped => "Uint8ClampedArray",
            TypedKind::Int16 => "Int16Array",
            TypedKind::Uint16 => "Uint16Array",
            TypedKind::Int32 => "Int32Array",
            TypedKind::Uint32 => "Uint32Array",
            TypedKind::Float32 => "Float32Array",
            TypedKind::Float64 => "Float64Array",
        }
    }

    pub fn from_name(name: &str) -> Option<TypedKind> {
        TypedKind::ALL.into_iter().find(|k| k.name() == name)
    }

    pub fn bytes_per_element(self) -> usize {
        match self {
            TypedKind::Int8 | TypedKind::Uint8 | TypedKind::Uint8Clamped => 1,
            TypedKind::Int16 | TypedKind::Uint16 => 2,
            TypedKind::Int32 | TypedKind::Uint32 | TypedKind::Float32 => 4,
            TypedKind::Float64 => 8,
        }
    }

    pub fn is_float(self) -> bool {
        matches!(self, TypedKind::Float32 | TypedKind::Float64)
    }

    /// Read one element from little-endian bytes (the host
    /// order typed arrays expose on every platform Crabby
    /// targets; DataView does explicit endianness instead).
    pub fn read_le(self, bytes: &[u8]) -> f64 {
        match self {
            TypedKind::Int8 => bytes[0] as i8 as f64,
            TypedKind::Uint8 | TypedKind::Uint8Clamped => bytes[0] as f64,
            TypedKind::Int16 => i16::from_le_bytes([bytes[0], bytes[1]]) as f64,
            TypedKind::Uint16 => u16::from_le_bytes([bytes[0], bytes[1]]) as f64,
            TypedKind::Int32 => i32::from_le_bytes(bytes[..4].try_into().unwrap()) as f64,
            TypedKind::Uint32 => u32::from_le_bytes(bytes[..4].try_into().unwrap()) as f64,
            TypedKind::Float32 => f32::from_le_bytes(bytes[..4].try_into().unwrap()) as f64,
            TypedKind::Float64 => f64::from_le_bytes(bytes[..8].try_into().unwrap()),
        }
    }

    /// Convert a JS number to this element kind's bytes:
    /// integer kinds wrap modulo 2^n (ToIntegerOrInfinity then
    /// modulo, NaN/Infinity become 0), clamped clamps with
    /// round-half-to-even, floats round to f32/f64.
    pub fn write_le(self, value: f64) -> Vec<u8> {
        match self {
            TypedKind::Int8 => vec![wrap_int(value, 8) as u8],
            TypedKind::Uint8 => vec![wrap_int(value, 8) as u8],
            TypedKind::Uint8Clamped => vec![clamp_u8(value)],
            TypedKind::Int16 | TypedKind::Uint16 => {
                (wrap_int(value, 16) as u16).to_le_bytes().to_vec()
            }
            TypedKind::Int32 | TypedKind::Uint32 => {
                (wrap_int(value, 32) as u32).to_le_bytes().to_vec()
            }
            TypedKind::Float32 => (value as f32).to_le_bytes().to_vec(),
            TypedKind::Float64 => value.to_le_bytes().to_vec(),
        }
    }
}

/// JS integer conversion for typed arrays: truncate toward
/// zero, NaN and infinities become 0, then modulo 2^bits.
pub fn wrap_int(value: f64, bits: u32) -> i64 {
    if !value.is_finite() {
        return 0;
    }
    let modulus = 2f64.powi(bits as i32);
    let wrapped = value.trunc().rem_euclid(modulus);
    // wrapped < 2^32 fits i64 exactly.
    wrapped as i64
}

/// Uint8ClampedArray conversion: clamp 0..=255, round half
/// to even, NaN becomes 0.
pub fn clamp_u8(value: f64) -> u8 {
    if value.is_nan() || value <= 0.0 {
        0
    } else if value >= 255.0 {
        255
    } else {
        // f64::round_ties_even is stable since Rust 1.77.
        value.round_ties_even() as u8
    }
}

/// DataView element kinds (no clamped variant).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DataViewKind {
    Int8,
    Uint8,
    Int16,
    Uint16,
    Int32,
    Uint32,
    Float32,
    Float64,
}

impl DataViewKind {
    pub fn bytes(self) -> usize {
        match self {
            DataViewKind::Int8 | DataViewKind::Uint8 => 1,
            DataViewKind::Int16 | DataViewKind::Uint16 => 2,
            DataViewKind::Int32 | DataViewKind::Uint32 | DataViewKind::Float32 => 4,
            DataViewKind::Float64 => 8,
        }
    }

    pub fn read(self, bytes: &[u8], little_endian: bool) -> f64 {
        let mut buf = [0u8; 8];
        buf[..bytes.len()].copy_from_slice(bytes);
        if !little_endian {
            buf[..bytes.len()].reverse();
        }
        // Now little-endian in buf; reuse the typed reader.
        let kind = match self {
            DataViewKind::Int8 => TypedKind::Int8,
            DataViewKind::Uint8 => TypedKind::Uint8,
            DataViewKind::Int16 => TypedKind::Int16,
            DataViewKind::Uint16 => TypedKind::Uint16,
            DataViewKind::Int32 => TypedKind::Int32,
            DataViewKind::Uint32 => TypedKind::Uint32,
            DataViewKind::Float32 => TypedKind::Float32,
            DataViewKind::Float64 => TypedKind::Float64,
        };
        kind.read_le(&buf)
    }

    pub fn write(self, value: f64, little_endian: bool) -> Vec<u8> {
        let kind = match self {
            DataViewKind::Int8 => TypedKind::Int8,
            DataViewKind::Uint8 => TypedKind::Uint8,
            DataViewKind::Int16 => TypedKind::Int16,
            DataViewKind::Uint16 => TypedKind::Uint16,
            DataViewKind::Int32 => TypedKind::Int32,
            DataViewKind::Uint32 => TypedKind::Uint32,
            DataViewKind::Float32 => TypedKind::Float32,
            DataViewKind::Float64 => TypedKind::Float64,
        };
        let mut bytes = kind.write_le(value);
        if !little_endian {
            bytes.reverse();
        }
        bytes
    }
}

// ------------------------------------------------------------ blob / misc

/// File API blob type normalization: if the type contains
/// any byte outside printable ASCII (0x20..=0x7e) the type
/// becomes empty; otherwise it is lowercased.
pub fn normalize_blob_type(raw: &str) -> String {
    if raw.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        raw.to_ascii_lowercase()
    } else {
        String::new()
    }
}

/// Relative-index slice bounds (`Blob.slice`, typed-array
/// `subarray`/`slice`, `ArrayBuffer.slice`): negative counts
/// from the end, both clamp into `0..=len`, end before start
/// yields an empty range at start.
pub fn slice_range(len: usize, start: Option<f64>, end: Option<f64>) -> (usize, usize) {
    fn relative(len: usize, value: Option<f64>, default: usize) -> usize {
        match value {
            None => default,
            Some(v) if v.is_nan() => 0,
            Some(v) if v < 0.0 => len.saturating_sub((-v.trunc()) as usize),
            Some(v) => (v.trunc() as usize).min(len),
        }
    }
    let from = relative(len, start, 0);
    let to = relative(len, end, len);
    (from, to.max(from))
}

/// Legacy `DOMException.code` values for the names pages
/// actually branch on; 0 for everything else.
pub fn dom_exception_code(name: &str) -> u16 {
    match name {
        "IndexSizeError" => 1,
        "HierarchyRequestError" => 3,
        "WrongDocumentError" => 4,
        "InvalidCharacterError" => 5,
        "NoModificationAllowedError" => 7,
        "NotFoundError" => 8,
        "NotSupportedError" => 9,
        "InvalidStateError" => 11,
        "SyntaxError" => 12,
        "InvalidModificationError" => 13,
        "NamespaceError" => 14,
        "TypeMismatchError" => 17,
        "SecurityError" => 18,
        "NetworkError" => 19,
        "AbortError" => 20,
        "URLMismatchError" => 21,
        "QuotaExceededError" => 22,
        "TimeoutError" => 23,
        "InvalidNodeTypeError" => 24,
        "DataCloneError" => 25,
        _ => 0,
    }
}

/// Format 16 bytes as a version-4 UUID (version/variant bits
/// forced), for `crypto.randomUUID`.
pub fn format_uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

/// Random bytes for `crypto`: OS source where std can reach
/// one (`/dev/urandom`), otherwise a labeled xorshift
/// fallback seeded from time, pid and a process counter.
/// Returns the bytes and whether they came from the OS.
pub fn random_bytes(count: usize) -> (Vec<u8>, bool) {
    use std::io::Read;
    let mut out = vec![0u8; count];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        if file.read_exact(&mut out).is_ok() {
            return (out, true);
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut state = nanos
        ^ ((std::process::id() as u64) << 32)
        ^ COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
        ^ 0xa076_1d64_78bd_642f;
    if state == 0 {
        state = 0x9e37_79b9_7f4a_7c15;
    }
    for chunk in out.chunks_mut(8) {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let bits = state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
        chunk.copy_from_slice(&bits[..chunk.len()]);
    }
    (out, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_and_forgiving_decode() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hello world"), "aGVsbG8gd29ybGQ=");
        // Forgiving: whitespace, missing padding.
        assert_eq!(atob("aGVs bG8=\n").unwrap(), "hello");
        assert_eq!(atob("Zg").unwrap(), "f");
        assert_eq!(atob("Zm8").unwrap(), "fo");
        assert_eq!(atob("").unwrap(), "");
        // Remainder 1, bad chars, URL-safe alphabet: errors.
        assert!(atob("Z").is_err());
        assert!(atob("Zm9v!").is_err());
        assert!(atob("Zm9-").is_err());
        assert!(atob("Zg==Zg==").is_err());
    }

    #[test]
    fn btoa_latin1_only() {
        assert_eq!(btoa("hello").unwrap(), "aGVsbG8=");
        assert_eq!(btoa("\u{ff}").unwrap(), "/w==");
        assert_eq!(atob("/w==").unwrap(), "\u{ff}");
        assert!(btoa("\u{100}").is_err());
        assert!(btoa("snowman \u{2603}").is_err());
    }

    #[test]
    fn encoding_labels() {
        assert_eq!(Encoding::from_label(" UTF-8 "), Some(Encoding::Utf8));
        assert_eq!(Encoding::from_label("utf8"), Some(Encoding::Utf8));
        assert_eq!(Encoding::from_label("utf-16"), Some(Encoding::Utf16Le));
        assert_eq!(Encoding::from_label("UTF-16BE"), Some(Encoding::Utf16Be));
        assert_eq!(
            Encoding::from_label("iso-8859-1"),
            Some(Encoding::Windows1252)
        );
        assert_eq!(
            Encoding::from_label("us-ascii"),
            Some(Encoding::Windows1252)
        );
        assert_eq!(Encoding::from_label("shift_jis"), None);
        assert_eq!(Encoding::from_label("nonsense"), None);
        assert_eq!(Encoding::Utf16Le.name(), "utf-16le");
    }

    #[test]
    fn decode_utf8_bom_fatal_and_lossy() {
        assert_eq!(
            decode_bytes(Encoding::Utf8, &[0xef, 0xbb, 0xbf, b'a'], false, false).unwrap(),
            "a"
        );
        assert_eq!(
            decode_bytes(Encoding::Utf8, &[0xef, 0xbb, 0xbf, b'a'], false, true).unwrap(),
            "\u{feff}a"
        );
        assert_eq!(
            decode_bytes(Encoding::Utf8, &[b'a', 0xff, b'b'], false, false).unwrap(),
            "a\u{fffd}b"
        );
        assert!(decode_bytes(Encoding::Utf8, &[0xff], true, false).is_err());
        assert_eq!(
            decode_bytes(Encoding::Utf8, "caf\u{e9}".as_bytes(), true, false).unwrap(),
            "caf\u{e9}"
        );
    }

    #[test]
    fn decode_utf16_and_windows1252() {
        assert_eq!(
            decode_bytes(Encoding::Utf16Le, &[0xff, 0xfe, b'a', 0], false, false).unwrap(),
            "a"
        );
        assert_eq!(
            decode_bytes(Encoding::Utf16Be, &[0, b'a', 0x20, 0xac], false, false).unwrap(),
            "a\u{20ac}"
        );
        // Surrogate pair, odd tail, unpaired surrogate.
        assert_eq!(
            decode_bytes(Encoding::Utf16Le, &[0x3d, 0xd8, 0x00, 0xde], false, false).unwrap(),
            "\u{1f600}"
        );
        assert_eq!(
            decode_bytes(Encoding::Utf16Le, &[b'a', 0, b'b'], false, false).unwrap(),
            "a\u{fffd}"
        );
        assert!(decode_bytes(Encoding::Utf16Le, &[0x3d, 0xd8], true, false).is_err());
        assert_eq!(
            decode_bytes(
                Encoding::Windows1252,
                &[0x93, b'h', 0x94, 0x80],
                false,
                false
            )
            .unwrap(),
            "\u{201c}h\u{201d}\u{20ac}"
        );
    }

    #[test]
    fn complete_prefix_for_streaming() {
        // "caf" + first byte of a 2-byte sequence.
        assert_eq!(
            complete_prefix_len(Encoding::Utf8, &[b'c', b'a', b'f', 0xc3]),
            3
        );
        assert_eq!(
            complete_prefix_len(Encoding::Utf8, "caf\u{e9}".as_bytes()),
            5
        );
        // Invalid byte: complete, so it errors/replaces now.
        assert_eq!(complete_prefix_len(Encoding::Utf8, &[b'a', 0xff]), 2);
        assert_eq!(complete_prefix_len(Encoding::Utf16Le, &[b'a', 0, b'b']), 2);
        // Trailing high surrogate held back.
        assert_eq!(
            complete_prefix_len(Encoding::Utf16Le, &[b'a', 0, 0x3d, 0xd8]),
            2
        );
        assert_eq!(complete_prefix_len(Encoding::Windows1252, &[1, 2, 3]), 3);
    }

    #[test]
    fn encode_into_never_splits_code_points() {
        let mut dest = [0u8; 4];
        assert_eq!(encode_into("a\u{1f600}b", &mut dest), (1, 1));
        assert_eq!(&dest[..1], b"a");
        let mut dest = [0u8; 8];
        // a(1) + emoji(4) + b(1) = 6 bytes, 1+2+1 = 4 units.
        assert_eq!(encode_into("a\u{1f600}b", &mut dest), (4, 6));
        let mut empty: [u8; 0] = [];
        assert_eq!(encode_into("x", &mut empty), (0, 0));
    }

    #[test]
    fn typed_kind_conversions() {
        assert_eq!(
            TypedKind::from_name("Uint8ClampedArray"),
            Some(TypedKind::Uint8Clamped)
        );
        assert_eq!(TypedKind::from_name("BigInt64Array"), None);
        assert_eq!(TypedKind::Float64.bytes_per_element(), 8);
        // Wrap modulo, NaN/Infinity to 0, truncation.
        assert_eq!(TypedKind::Uint8.write_le(257.9), vec![1]);
        assert_eq!(TypedKind::Uint8.write_le(-1.0), vec![255]);
        assert_eq!(
            TypedKind::Int8.read_le(&TypedKind::Int8.write_le(200.0)),
            -56.0
        );
        assert_eq!(TypedKind::Uint32.write_le(f64::NAN), vec![0, 0, 0, 0]);
        assert_eq!(TypedKind::Int16.read_le(&[0xff, 0xff]), -1.0);
        assert_eq!(TypedKind::Uint16.read_le(&[0x34, 0x12]), 0x1234 as f64);
        // Clamped: round half to even.
        assert_eq!(clamp_u8(0.5), 0);
        assert_eq!(clamp_u8(1.5), 2);
        assert_eq!(clamp_u8(2.5), 2);
        assert_eq!(clamp_u8(-3.0), 0);
        assert_eq!(clamp_u8(300.0), 255);
        assert_eq!(clamp_u8(f64::NAN), 0);
        // Float32 rounding is visible.
        let f = TypedKind::Float32.read_le(&TypedKind::Float32.write_le(0.1));
        assert_eq!(f, 0.1f32 as f64);
        assert_ne!(f, 0.1f64);
    }

    #[test]
    fn data_view_endianness() {
        assert_eq!(
            DataViewKind::Uint16.read(&[0x12, 0x34], false),
            0x1234 as f64
        );
        assert_eq!(
            DataViewKind::Uint16.read(&[0x12, 0x34], true),
            0x3412 as f64
        );
        assert_eq!(
            DataViewKind::Int32.write(-2.0, false),
            vec![0xff, 0xff, 0xff, 0xfe]
        );
        assert_eq!(DataViewKind::Float64.bytes(), 8);
        let bytes = DataViewKind::Float32.write(1.5, true);
        assert_eq!(DataViewKind::Float32.read(&bytes, true), 1.5);
    }

    #[test]
    fn blob_type_slice_and_exception_codes() {
        assert_eq!(normalize_blob_type("Text/Plain"), "text/plain");
        assert_eq!(normalize_blob_type("text/plain;\u{2603}"), "");
        assert_eq!(slice_range(10, Some(-3.0), None), (7, 10));
        assert_eq!(slice_range(10, Some(2.0), Some(-1.0)), (2, 9));
        assert_eq!(slice_range(10, Some(8.0), Some(3.0)), (8, 8));
        assert_eq!(slice_range(10, None, None), (0, 10));
        assert_eq!(dom_exception_code("AbortError"), 20);
        assert_eq!(dom_exception_code("InvalidCharacterError"), 5);
        assert_eq!(dom_exception_code("WhateverError"), 0);
    }

    #[test]
    fn uuid_v4_shape_and_random() {
        let uuid = format_uuid_v4([0xff; 16]);
        assert_eq!(uuid, "ffffffff-ffff-4fff-bfff-ffffffffffff");
        let (bytes, _os) = random_bytes(32);
        assert_eq!(bytes.len(), 32);
        let (a, _) = random_bytes(16);
        let (b, _) = random_bytes(16);
        assert_ne!(a, b);
    }

    #[test]
    fn chief0641b_base64_cap_enforced_during_collect() {
        // Over-cap non-whitespace is refused with the cap
        // wording; whitespace does not count toward the cap
        // and trailing '=' stripping still applies first.
        let over = "A".repeat(MAX_WEBAPI_BYTES / 3 * 4 + 8);
        let err = base64_decode_forgiving(&over).unwrap_err();
        assert!(err.contains("size cap"), "{err}");
        let spaced = format!("{} \t\n", "QUJD".repeat(10));
        assert_eq!(base64_decode_forgiving(&spaced).unwrap(), b"ABC".repeat(10));
        assert_eq!(base64_decode_forgiving("QQ==").unwrap(), b"A");
        assert!(base64_decode_forgiving("Q").is_err());
    }

    #[test]
    fn chief0641b_btoa_cap_before_allocating() {
        let over = "A".repeat(MAX_WEBAPI_BYTES / 4 * 3 + 3);
        let err = btoa(&over).unwrap_err();
        assert!(err.contains("size cap"), "{err}");
        assert_eq!(btoa("ABC").unwrap(), "QUJD");
        assert!(btoa("\u{20ac}").is_err());
    }
}
