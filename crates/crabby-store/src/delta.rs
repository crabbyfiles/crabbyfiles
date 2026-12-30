//! Binary delta updates (`CRABDLT1`): create/apply a patch from an
//! installed artifact to its successor so an update downloads only
//! changed regions.
//!
//! Trust model: a delta is *untrusted bytes* until it reconstructs
//! exactly the artifact the signed manifest promised. The header
//! pins base size+SHA-256 and target size+SHA-256; [`apply_delta`]
//! refuses a base that does not match, bounds-checks every copy,
//! caps output, and verifies the reconstructed target hash before
//! returning. The manifest additionally pins the delta file's own
//! size+SHA-256 (see `DeltaEntry`), so a swapped delta is caught
//! before application too. Any failure means "fall back to the
//! full artifact", never "install something close".
//!
//! Format (little-endian): magic `CRABDLT1`, base_len u64,
//! base_sha256 32B, target_len u64, target_sha256 32B,
//! block_size u32, then ops until the target is complete:
//! `0x00` copy {offset u64, len u64} from the base,
//! `0x01` literal {len u64, bytes}. No trailing bytes allowed.
//!
//! Creation indexes base blocks by a 64-bit rolling hash and scans
//! the target at every offset, so insertions that shift everything
//! after them still match (aligned-block-only diffs do not).
//! Indexing is strided so at most [`MAX_INDEXED_WINDOWS`] base
//! windows are ever stored, however large the base: a match that
//! starts between indexed offsets is found at the next indexed
//! offset, with the skipped bytes carried as a literal, so the
//! stride can only cost delta size, never correctness. Matches
//! are byte-verified, so a hash collision can only cost size,
//! never correctness. Pure Rust, no new dependencies.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::{hex_encode, MAX_ARTIFACT_BYTES};

pub const DELTA_MAGIC: &[u8; 8] = b"CRABDLT1";
/// Default match window. Smaller finds more matches in small
/// artifacts; larger keeps the index small for big ones.
pub const DEFAULT_BLOCK_SIZE: usize = 4096;
const HEADER_LEN: usize = 8 + 8 + 32 + 8 + 32 + 4;
const OP_COPY: u8 = 0;
const OP_LITERAL: u8 = 1;
/// A delta at/above this fraction of the target is not worth the
/// extra failure modes; download the full artifact instead.
pub const DELTA_WORTHWHILE_NUM: u64 = 9;
pub const DELTA_WORTHWHILE_DEN: u64 = 10;
/// Cap on indexed base windows during creation. Indexing every
/// offset of a 512 MiB base would store ~512M hash entries; the
/// stride below bounds the index to this many entries instead.
pub const MAX_INDEXED_WINDOWS: usize = 262_144;

/// Stride between indexed base window starts: 1 while every
/// window fits under [`MAX_INDEXED_WINDOWS`], otherwise the
/// smallest stride that brings the indexed count under the cap.
fn index_stride(base_len: usize, block: usize) -> usize {
    if base_len < block {
        return 1;
    }
    let windows = base_len - block + 1;
    windows.div_ceil(MAX_INDEXED_WINDOWS).max(1)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeltaError {
    Invalid(String),
    BaseMismatch {
        expected: String,
        actual: String,
    },
    TargetMismatch {
        expected: String,
        actual: String,
    },
    /// Reading the base/delta or writing the reconstructed
    /// target failed ([`apply_delta_streaming`] only; the
    /// in-memory [`apply_delta`] has no I/O to fail).
    Io(String),
}
impl fmt::Display for DeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeltaError::Invalid(m) => write!(f, "invalid delta: {m}"),
            DeltaError::BaseMismatch { expected, actual } => write!(
                f,
                "delta base mismatch (expected sha256 {expected}, installed artifact is {actual}); use the full download"
            ),
            DeltaError::TargetMismatch { expected, actual } => write!(
                f,
                "delta reconstructed wrong artifact (expected sha256 {expected}, got {actual}); refusing"
            ),
            DeltaError::Io(m) => write!(f, "delta I/O error: {m}"),
        }
    }
}
impl std::error::Error for DeltaError {}
pub type Result<T> = std::result::Result<T, DeltaError>;

fn invalid<T>(m: impl Into<String>) -> Result<T> {
    Err(DeltaError::Invalid(m.into()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaHeader {
    pub base_len: u64,
    pub base_sha256_hex: String,
    pub target_len: u64,
    pub target_sha256_hex: String,
    pub block_size: u32,
    pub delta_len: usize,
}

impl DeltaHeader {
    /// Bytes saved versus downloading the full target (negative
    /// when the delta is bigger, which creation should prevent).
    pub fn savings_bytes(&self) -> i64 {
        (self.target_len.min(i64::MAX as u64) as i64)
            .saturating_sub(self.delta_len.min(i64::MAX as usize) as i64)
    }
    pub fn worthwhile(&self) -> bool {
        is_worthwhile(self.delta_len as u64, self.target_len)
    }
}

pub fn is_worthwhile(delta_len: u64, target_len: u64) -> bool {
    target_len > 0
        && delta_len.saturating_mul(DELTA_WORTHWHILE_DEN)
            < target_len.saturating_mul(DELTA_WORTHWHILE_NUM)
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    foundation::crypto::sha256(bytes)
}

/// Polynomial rolling hash over a fixed window (mod 2^64).
struct Rolling {
    hash: u64,
    pow: u64, // BASE^(window-1)
    window: usize,
}
const ROLL_BASE: u64 = 257;
impl Rolling {
    fn new(bytes: &[u8]) -> Self {
        let mut hash = 0u64;
        for &b in bytes {
            hash = hash.wrapping_mul(ROLL_BASE).wrapping_add(b as u64 + 1);
        }
        let mut pow = 1u64;
        for _ in 1..bytes.len() {
            pow = pow.wrapping_mul(ROLL_BASE);
        }
        Rolling {
            hash,
            pow,
            window: bytes.len(),
        }
    }
    fn slide(&mut self, out: u8, into: u8) {
        self.hash = self
            .hash
            .wrapping_sub((out as u64 + 1).wrapping_mul(self.pow))
            .wrapping_mul(ROLL_BASE)
            .wrapping_add(into as u64 + 1);
        let _ = self.window;
    }
}

enum Op {
    Copy { offset: usize, len: usize },
    Literal { start: usize, len: usize },
}

/// Create a delta from `base` to `target`. The result always
/// applies cleanly to `base`; callers should still check
/// [`is_worthwhile`] before publishing it in a manifest.
pub fn create_delta(base: &[u8], target: &[u8]) -> Vec<u8> {
    // Adaptive window: for a very large base, grow the block so
    // matches stay coarse-grained; small artifacts keep the
    // fine-grained default. The index itself is bounded by the
    // stride in `create_delta_with_block_size` either way.
    let mut block = DEFAULT_BLOCK_SIZE;
    while base.len() / block > 262_144 && block < (1 << 20) {
        block *= 2;
    }
    create_delta_with_block_size(base, target, block)
}

pub fn create_delta_with_block_size(base: &[u8], target: &[u8], block_size: usize) -> Vec<u8> {
    let block = block_size.clamp(64, 1 << 20);
    let mut ops: Vec<Op> = Vec::new();
    let mut literal_start = 0usize;
    let mut pos = 0usize;

    // Index strided base window starts that can begin a full
    // block, capped at MAX_INDEXED_WINDOWS entries however large
    // the base is (every offset of a 512 MiB base would be
    // ~512M entries). The rolling hash still slides over every
    // offset; only insertion is strided. A target match starting
    // between indexed offsets is picked up at the next indexed
    // offset, the skipped bytes falling back to a literal, so
    // the delta stays correct. First offset per hash wins; later
    // duplicates add nothing.
    let mut index: HashMap<u64, usize> = HashMap::new();
    if base.len() >= block && target.len() >= block {
        let stride = index_stride(base.len(), block);
        index.reserve((base.len() - block + 1).div_ceil(stride));
        let mut roll = Rolling::new(&base[..block]);
        index.entry(roll.hash).or_insert(0);
        for i in 1..=(base.len() - block) {
            roll.slide(base[i - 1], base[i + block - 1]);
            if i % stride == 0 {
                index.entry(roll.hash).or_insert(i);
            }
        }
    }

    let push_literal = |ops: &mut Vec<Op>, start: usize, end: usize| {
        if end > start {
            ops.push(Op::Literal {
                start,
                len: end - start,
            });
        }
    };

    if index.is_empty() {
        push_literal(&mut ops, 0, target.len());
    } else {
        // Invariant: `roll` hashes target[pos..pos+block].
        let mut roll = Rolling::new(&target[..block]);
        while pos + block <= target.len() {
            let matched = index.get(&roll.hash).and_then(|&off| {
                if base[off..off + block] == target[pos..pos + block] {
                    let mut len = block;
                    while off + len < base.len()
                        && pos + len < target.len()
                        && base[off + len] == target[pos + len]
                    {
                        len += 1;
                    }
                    Some((off, len))
                } else {
                    None
                }
            });
            match matched {
                Some((off, len)) => {
                    push_literal(&mut ops, literal_start, pos);
                    match ops.last_mut() {
                        Some(Op::Copy { offset, len: prev }) if *offset + *prev == off => {
                            *prev += len;
                        }
                        _ => ops.push(Op::Copy { offset: off, len }),
                    }
                    pos += len;
                    literal_start = pos;
                    if pos + block <= target.len() {
                        roll = Rolling::new(&target[pos..pos + block]);
                    }
                }
                None => {
                    if pos + block < target.len() {
                        roll.slide(target[pos], target[pos + block]);
                    }
                    pos += 1;
                }
            }
        }
        push_literal(&mut ops, literal_start, target.len());
    }

    let mut out = Vec::with_capacity(HEADER_LEN + target.len() / 8 + 64);
    out.extend_from_slice(DELTA_MAGIC);
    out.extend_from_slice(&(base.len() as u64).to_le_bytes());
    out.extend_from_slice(&sha(base));
    out.extend_from_slice(&(target.len() as u64).to_le_bytes());
    out.extend_from_slice(&sha(target));
    out.extend_from_slice(&(block as u32).to_le_bytes());
    for op in ops {
        match op {
            Op::Copy { offset, len } => {
                out.push(OP_COPY);
                out.extend_from_slice(&(offset as u64).to_le_bytes());
                out.extend_from_slice(&(len as u64).to_le_bytes());
            }
            Op::Literal { start, len } => {
                out.push(OP_LITERAL);
                out.extend_from_slice(&(len as u64).to_le_bytes());
                out.extend_from_slice(&target[start..start + len]);
            }
        }
    }
    out
}

fn read_u64(bytes: &[u8], at: &mut usize) -> Result<u64> {
    let end = at.checked_add(8).filter(|e| *e <= bytes.len());
    match end {
        Some(e) => {
            let v = u64::from_le_bytes(bytes[*at..e].try_into().unwrap());
            *at = e;
            Ok(v)
        }
        None => invalid("truncated delta"),
    }
}

/// Parse and validate the header without applying. Does not prove
/// the ops reconstruct the target; only [`apply_delta`] does.
pub fn inspect_delta(delta: &[u8]) -> Result<DeltaHeader> {
    if delta.len() < HEADER_LEN || &delta[..8] != DELTA_MAGIC {
        return invalid("missing CRABDLT1 header");
    }
    let mut at = 8usize;
    let base_len = read_u64(delta, &mut at)?;
    let base_sha = hex_encode(&delta[at..at + 32]);
    at += 32;
    let target_len = read_u64(delta, &mut at)?;
    let target_sha = hex_encode(&delta[at..at + 32]);
    at += 32;
    let block_size = u32::from_le_bytes(delta[at..at + 4].try_into().unwrap());
    if base_len > MAX_ARTIFACT_BYTES || target_len > MAX_ARTIFACT_BYTES {
        return invalid("delta declares an artifact over the size cap");
    }
    if !(64..=(1 << 20)).contains(&block_size) {
        return invalid("delta block size out of range");
    }
    Ok(DeltaHeader {
        base_len,
        base_sha256_hex: base_sha,
        target_len,
        target_sha256_hex: target_sha,
        block_size,
        delta_len: delta.len(),
    })
}

/// Reconstruct the target from `base` + `delta`, verifying both
/// hashes. On any error nothing is returned.
pub fn apply_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>> {
    let header = inspect_delta(delta)?;
    if base.len() as u64 != header.base_len || hex_encode(&sha(base)) != header.base_sha256_hex {
        return Err(DeltaError::BaseMismatch {
            expected: header.base_sha256_hex.clone(),
            actual: hex_encode(&sha(base)),
        });
    }
    let mut at = HEADER_LEN;
    // Cap the up-front allocation: the header is untrusted
    // until the target hash verifies, so a 92-byte delta
    // declaring a 512 MiB target must not force a 512 MiB
    // allocation before a single op is checked. The vec
    // grows as verified ops actually produce bytes.
    let mut out: Vec<u8> = Vec::with_capacity((header.target_len as usize).min(1024 * 1024));
    while (out.len() as u64) < header.target_len {
        let Some(&tag) = delta.get(at) else {
            return invalid("delta ends before target is complete");
        };
        at += 1;
        match tag {
            OP_COPY => {
                let offset = read_u64(delta, &mut at)?;
                let len = read_u64(delta, &mut at)?;
                if len == 0 {
                    return invalid("zero-length copy op");
                }
                if offset > MAX_ARTIFACT_BYTES || len > MAX_ARTIFACT_BYTES {
                    return invalid("copy op outside base");
                }
                let (offset, len) = (offset as usize, len as usize);
                let end = offset
                    .checked_add(len)
                    .filter(|e| *e <= base.len())
                    .ok_or_else(|| DeltaError::Invalid("copy op outside base".into()))?;
                if out.len() + len > header.target_len as usize {
                    return invalid("copy op overruns target");
                }
                out.extend_from_slice(&base[offset..end]);
            }
            OP_LITERAL => {
                let len = read_u64(delta, &mut at)?;
                if len > MAX_ARTIFACT_BYTES {
                    return invalid("literal op overruns target");
                }
                let len = len as usize;
                if len == 0 {
                    return invalid("zero-length literal op");
                }
                let end = at
                    .checked_add(len)
                    .filter(|e| *e <= delta.len())
                    .ok_or_else(|| DeltaError::Invalid("literal op truncated".into()))?;
                if out.len() + len > header.target_len as usize {
                    return invalid("literal op overruns target");
                }
                out.extend_from_slice(&delta[at..end]);
                at = end;
            }
            other => return invalid(format!("unknown delta op {other}")),
        }
    }
    if at != delta.len() {
        return invalid("trailing bytes after delta");
    }
    let actual = hex_encode(&sha(&out));
    if actual != header.target_sha256_hex {
        return Err(DeltaError::TargetMismatch {
            expected: header.target_sha256_hex,
            actual,
        });
    }
    Ok(out)
}

fn delta_io(e: io::Error) -> DeltaError {
    DeltaError::Io(e.to_string())
}

/// Read exactly `buf.len()` delta bytes; EOF before that is a
/// truncated (invalid) delta, any other failure is I/O.
fn read_delta_exact(delta: &mut dyn Read, buf: &mut [u8], truncated: &str) -> Result<()> {
    delta.read_exact(buf).map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            DeltaError::Invalid(truncated.into())
        } else {
            delta_io(e)
        }
    })
}

fn read_delta_u64(delta: &mut dyn Read) -> Result<u64> {
    let mut bytes = [0u8; 8];
    read_delta_exact(delta, &mut bytes, "truncated delta")?;
    Ok(u64::from_le_bytes(bytes))
}

/// Streaming twin of [`apply_delta`] with the identical trust
/// model: the header is validated, the base is stream-hashed
/// and must match the pinned size+SHA-256, every op is
/// bounds-checked against the base and the declared target
/// length (zero-length and unknown ops refused, output capped
/// by the header's `target_len`, itself capped at
/// `MAX_ARTIFACT_BYTES`), trailing delta bytes are refused,
/// and the reconstructed target's SHA-256 is verified before
/// success. Neither the base, the delta, nor the target is
/// ever held whole: all movement is in 64 KiB chunks and a
/// literal op's declared length is never allocated.
///
/// `base` is read from its start: it is seeked to offset 0
/// before hashing regardless of its incoming position, and
/// copy ops seek it again, so its final position is
/// unspecified. `delta` is consumed from its current
/// position. On any error `out` may already contain partial
/// (unverified) bytes — the caller must discard them, e.g.
/// by writing to a temp file that is deleted on failure and
/// only staged/renamed after this returns `Ok`. Returns the
/// reconstructed target length.
pub fn apply_delta_streaming<B: Read + Seek>(
    base: &mut B,
    delta: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<u64> {
    let mut header_bytes = [0u8; HEADER_LEN];
    read_delta_exact(delta, &mut header_bytes, "missing CRABDLT1 header")?;
    // Reuse the in-memory header validation (magic, size caps,
    // block-size range). `header.delta_len` is just the header
    // length here, not the delta's total length; nothing below
    // may use it as such.
    let header = inspect_delta(&header_bytes)?;

    let mut buf = vec![0u8; 64 * 1024];
    // Stream-hash the whole base from its start. Reading past
    // the artifact cap is refused outright (the header already
    // caps the declared base at the cap, so a longer base can
    // never match); a base within the cap is hashed to the end
    // so a mismatch reports its actual SHA-256.
    base.seek(SeekFrom::Start(0)).map_err(delta_io)?;
    let mut base_hasher = foundation::crypto::Sha256::new();
    let mut base_len = 0u64;
    loop {
        let n = base.read(&mut buf).map_err(delta_io)?;
        if n == 0 {
            break;
        }
        base_hasher.update(&buf[..n]);
        base_len = base_len.saturating_add(n as u64);
        if base_len > MAX_ARTIFACT_BYTES {
            return invalid("base exceeds size cap");
        }
    }
    let base_actual = hex_encode(&base_hasher.finalize());
    if base_len != header.base_len || base_actual != header.base_sha256_hex {
        return Err(DeltaError::BaseMismatch {
            expected: header.base_sha256_hex.clone(),
            actual: base_actual,
        });
    }

    let mut target_hasher = foundation::crypto::Sha256::new();
    let mut produced = 0u64;
    while produced < header.target_len {
        let mut tag = [0u8; 1];
        read_delta_exact(delta, &mut tag, "delta ends before target is complete")?;
        match tag[0] {
            OP_COPY => {
                let offset = read_delta_u64(delta)?;
                let len = read_delta_u64(delta)?;
                if len == 0 {
                    return invalid("zero-length copy op");
                }
                if offset > MAX_ARTIFACT_BYTES || len > MAX_ARTIFACT_BYTES {
                    return invalid("copy op outside base");
                }
                // The base was just verified to be exactly
                // `header.base_len` bytes, so that is the bound.
                let in_base = offset
                    .checked_add(len)
                    .is_some_and(|end| end <= header.base_len);
                if !in_base {
                    return invalid("copy op outside base");
                }
                if produced + len > header.target_len {
                    return invalid("copy op overruns target");
                }
                base.seek(SeekFrom::Start(offset)).map_err(delta_io)?;
                let mut remaining = len;
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = base.read(&mut buf[..want]).map_err(delta_io)?;
                    if n == 0 {
                        // Bounds were checked against the
                        // verified length, so this means the
                        // base shrank under us mid-apply.
                        return Err(DeltaError::Io(
                            "base ended inside a copy op (changed during apply?)".into(),
                        ));
                    }
                    target_hasher.update(&buf[..n]);
                    out.write_all(&buf[..n]).map_err(delta_io)?;
                    remaining -= n as u64;
                }
                produced += len;
            }
            OP_LITERAL => {
                let len = read_delta_u64(delta)?;
                if len > MAX_ARTIFACT_BYTES {
                    return invalid("literal op overruns target");
                }
                if len == 0 {
                    return invalid("zero-length literal op");
                }
                if produced + len > header.target_len {
                    return invalid("literal op overruns target");
                }
                // Stream the literal in chunks; its declared
                // length is never allocated up front.
                let mut remaining = len;
                while remaining > 0 {
                    let want = remaining.min(buf.len() as u64) as usize;
                    let n = delta.read(&mut buf[..want]).map_err(delta_io)?;
                    if n == 0 {
                        return invalid("literal op truncated");
                    }
                    target_hasher.update(&buf[..n]);
                    out.write_all(&buf[..n]).map_err(delta_io)?;
                    remaining -= n as u64;
                }
                produced += len;
            }
            other => return invalid(format!("unknown delta op {other}")),
        }
    }
    // No trailing bytes: one extra read must hit EOF exactly.
    let mut extra = [0u8; 1];
    if delta.read(&mut extra).map_err(delta_io)? != 0 {
        return invalid("trailing bytes after delta");
    }
    let actual = hex_encode(&target_hasher.finalize());
    if actual != header.target_sha256_hex {
        return Err(DeltaError::TargetMismatch {
            expected: header.target_sha256_hex,
            actual,
        });
    }
    out.flush().map_err(delta_io)?;
    Ok(header.target_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
        let mut s = seed | 1;
        (0..len)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 32) as u8
            })
            .collect()
    }

    #[test]
    fn roundtrip_identical_small_and_empty() {
        for (base, target) in [
            (vec![], vec![]),
            (vec![], b"new".to_vec()),
            (b"old".to_vec(), vec![]),
            (b"same bytes".to_vec(), b"same bytes".to_vec()),
            (pseudo_random(1, 1000), pseudo_random(2, 900)),
        ] {
            let d = create_delta(&base, &target);
            assert_eq!(apply_delta(&base, &d).unwrap(), target);
            let h = inspect_delta(&d).unwrap();
            assert_eq!(h.target_len, target.len() as u64);
            assert_eq!(h.base_sha256_hex, hex_encode(&sha(&base)));
        }
    }

    #[test]
    fn small_edit_and_shifted_insert_stay_small() {
        let base = pseudo_random(42, 512 * 1024);
        let mut edited = base.clone();
        edited[100_000..100_050].copy_from_slice(&[0xAB; 50]);
        let d = create_delta(&base, &edited);
        assert_eq!(apply_delta(&base, &d).unwrap(), edited);
        assert!(d.len() < 16 * 1024, "edit delta was {} bytes", d.len());
        assert!(is_worthwhile(d.len() as u64, edited.len() as u64));

        // Insert at the front shifts every later byte; a rolling
        // scan must still match the shifted body.
        let mut shifted = b"INSERTED-HEADER".to_vec();
        shifted.extend_from_slice(&base);
        let d = create_delta(&base, &shifted);
        assert_eq!(apply_delta(&base, &d).unwrap(), shifted);
        assert!(d.len() < 16 * 1024, "shift delta was {} bytes", d.len());

        // Identical artifacts: header + one copy op.
        let d = create_delta(&base, &base);
        assert!(d.len() < 256, "identical delta was {} bytes", d.len());
        assert_eq!(apply_delta(&base, &d).unwrap(), base);
    }

    #[test]
    fn unrelated_target_is_not_worthwhile() {
        let base = pseudo_random(7, 64 * 1024);
        let target = pseudo_random(8, 64 * 1024);
        let d = create_delta(&base, &target);
        assert_eq!(apply_delta(&base, &d).unwrap(), target);
        assert!(!is_worthwhile(d.len() as u64, target.len() as u64));
        assert!(!inspect_delta(&d).unwrap().worthwhile());
    }

    #[test]
    fn wrong_base_tamper_and_truncation_refused() {
        let base = pseudo_random(3, 32 * 1024);
        let mut target = base.clone();
        target[10] ^= 0xff;
        let d = create_delta(&base, &target);
        // Wrong installed artifact.
        let other = pseudo_random(4, 32 * 1024);
        assert!(matches!(
            apply_delta(&other, &d),
            Err(DeltaError::BaseMismatch { .. })
        ));
        // Tampered literal/copy bytes.
        let mut bad = d.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(apply_delta(&base, &bad).is_err());
        // Tampered header hash.
        let mut bad = d.clone();
        bad[20] ^= 0xff;
        assert!(apply_delta(&base, &bad).is_err());
        // Truncation and trailing garbage.
        assert!(apply_delta(&base, &d[..d.len() - 3]).is_err());
        let mut long = d.clone();
        long.push(0);
        assert!(apply_delta(&base, &long).is_err());
        assert!(inspect_delta(b"not a delta").is_err());
        assert!(inspect_delta(&[]).is_err());
    }

    #[test]
    fn crafted_out_of_bounds_ops_refused() {
        let base = b"0123456789".to_vec();
        let target = b"0123456789".to_vec();
        let mut d = create_delta_with_block_size(&base, &target, 64);
        // Rewrite as a copy far outside the base.
        d.truncate(HEADER_LEN);
        d.push(OP_COPY);
        d.extend_from_slice(&1_000_000u64.to_le_bytes());
        d.extend_from_slice(&10u64.to_le_bytes());
        assert!(apply_delta(&base, &d).is_err());
        // Literal claiming more than the target.
        let mut d = create_delta_with_block_size(&base, &target, 64);
        d.truncate(HEADER_LEN);
        d.push(OP_LITERAL);
        d.extend_from_slice(&11u64.to_le_bytes());
        d.extend_from_slice(b"0123456789X");
        assert!(apply_delta(&base, &d).is_err());
    }

    #[test]
    fn strided_index_bounds_windows_and_stays_correct() {
        // Stride arithmetic, including the 512 MiB audit case,
        // without allocating a 512 MiB base.
        assert_eq!(index_stride(100, 64), 1);
        assert_eq!(index_stride(MAX_INDEXED_WINDOWS + 63, 64), 1);
        assert_eq!(index_stride(MAX_INDEXED_WINDOWS + 64, 64), 2);
        let stride = index_stride(512 * 1024 * 1024, DEFAULT_BLOCK_SIZE);
        let windows = 512 * 1024 * 1024 - DEFAULT_BLOCK_SIZE + 1;
        assert!(windows.div_ceil(stride) <= MAX_INDEXED_WINDOWS);

        // >262144 windows at a 64-byte block forces stride 2:
        // matches starting at odd base offsets are not indexed,
        // yet reconstruction must stay exact (literal fallback
        // up to the next indexed offset), for both an in-place
        // edit and a shift that misaligns the whole body.
        let base = pseudo_random(11, 400_000);
        assert!(index_stride(base.len(), 64) > 1);
        let mut edited = base.clone();
        edited[123_457..123_497].copy_from_slice(&[0xCD; 40]);
        let d = create_delta_with_block_size(&base, &edited, 64);
        assert_eq!(apply_delta(&base, &d).unwrap(), edited);
        assert!(
            d.len() < 16 * 1024,
            "strided edit delta was {} bytes",
            d.len()
        );

        let mut shifted = vec![0x5Au8; 7];
        shifted.extend_from_slice(&base);
        let d = create_delta_with_block_size(&base, &shifted, 64);
        assert_eq!(apply_delta(&base, &d).unwrap(), shifted);
        assert!(
            d.len() < 16 * 1024,
            "strided shift delta was {} bytes",
            d.len()
        );
    }

    #[test]
    fn crafted_huge_target_header_refused_without_preallocating_it() {
        // Header declares the 512 MiB cap but carries no ops:
        // apply must refuse on the missing ops, not allocate
        // the declared target first.
        let base = b"base".to_vec();
        let mut d = create_delta(&base, b"target");
        d[8 + 8 + 32..8 + 8 + 32 + 8].copy_from_slice(&MAX_ARTIFACT_BYTES.to_le_bytes());
        d.truncate(HEADER_LEN);
        assert!(apply_delta(&base, &d).is_err());
    }

    fn stream_apply(base: &[u8], delta: &[u8]) -> (Result<u64>, Vec<u8>) {
        let mut out = Vec::new();
        let result = apply_delta_streaming(
            &mut io::Cursor::new(base),
            &mut io::Cursor::new(delta),
            &mut out,
        );
        (result, out)
    }

    #[test]
    fn chief1741_streaming_roundtrip_empty_small_and_multi_chunk() {
        // Empty and small targets, including from an empty base.
        for (base, target) in [
            (vec![], vec![]),
            (vec![], b"new".to_vec()),
            (b"old".to_vec(), vec![]),
            (b"same bytes".to_vec(), b"same bytes".to_vec()),
        ] {
            let d = create_delta(&base, &target);
            let (result, out) = stream_apply(&base, &d);
            assert_eq!(result.unwrap(), target.len() as u64);
            assert_eq!(out, target);
        }
        // Small edit in a multi-chunk base.
        let base = pseudo_random(21, 300 * 1024);
        let mut edited = base.clone();
        edited[150_000..150_050].copy_from_slice(&[0xAB; 50]);
        let d = create_delta(&base, &edited);
        let (result, out) = stream_apply(&base, &d);
        assert_eq!(result.unwrap(), edited.len() as u64);
        assert_eq!(out, edited);
        // >256 KiB base/target with a >64 KiB inserted literal
        // between copies, so both op kinds stream over several
        // chunks. The base cursor deliberately starts mid-stream:
        // apply must seek it back to its start.
        let mut target = base[..100 * 1024].to_vec();
        target.extend_from_slice(&pseudo_random(22, 100 * 1024));
        target.extend_from_slice(&base[100 * 1024..]);
        assert!(target.len() > 256 * 1024);
        let d = create_delta(&base, &target);
        let mut base_cursor = io::Cursor::new(&base);
        base_cursor.set_position(12345);
        let mut out = Vec::new();
        let written =
            apply_delta_streaming(&mut base_cursor, &mut io::Cursor::new(&d), &mut out).unwrap();
        assert_eq!(written, target.len() as u64);
        assert_eq!(out, target);
    }

    #[test]
    fn chief1741_streaming_wrong_base_refused_with_actual_hash() {
        let base = pseudo_random(23, 32 * 1024);
        let mut target = base.clone();
        target[10] ^= 0xff;
        let d = create_delta(&base, &target);
        let other = pseudo_random(24, 32 * 1024);
        let (result, out) = stream_apply(&other, &d);
        match result {
            Err(DeltaError::BaseMismatch { expected, actual }) => {
                assert_eq!(expected, hex_encode(&sha(&base)));
                assert_eq!(actual, hex_encode(&sha(&other)));
            }
            other_result => panic!("expected BaseMismatch, got {other_result:?}"),
        }
        assert!(out.is_empty(), "nothing written before base verifies");
        // A shorter base is a mismatch too, not a truncation.
        let (result, _) = stream_apply(&base[..100], &d);
        assert!(matches!(result, Err(DeltaError::BaseMismatch { .. })));
    }

    #[test]
    fn chief1741_streaming_tampered_truncated_trailing_refused() {
        let base = pseudo_random(25, 32 * 1024);
        let mut target = base.clone();
        target[10] ^= 0xff;
        let d = create_delta(&base, &target);
        // Tampered literal byte (literal-only delta from a
        // sub-block base): target hash refuses.
        let lit_base = pseudo_random(26, 100);
        let lit_target = pseudo_random(27, 200);
        let mut bad = create_delta(&lit_base, &lit_target);
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        let (result, _) = stream_apply(&lit_base, &bad);
        assert!(
            matches!(result, Err(DeltaError::TargetMismatch { .. })),
            "{result:?}"
        );
        // Tampered header base hash.
        let mut bad = d.clone();
        bad[20] ^= 0xff;
        assert!(stream_apply(&base, &bad).0.is_err());
        // Truncated inside the header, inside the ops, and
        // with the target incomplete.
        assert!(stream_apply(&base, &d[..HEADER_LEN - 1]).0.is_err());
        assert!(stream_apply(&base, &d[..d.len() - 3]).0.is_err());
        assert!(stream_apply(&base, &d[..HEADER_LEN]).0.is_err());
        // Trailing garbage after a complete target.
        let mut long = d.clone();
        long.push(0);
        let (result, _) = stream_apply(&base, &long);
        assert!(matches!(result, Err(DeltaError::Invalid(_))), "{result:?}");
    }

    #[test]
    fn chief1741_streaming_crafted_out_of_bounds_copy_refused() {
        let base = b"0123456789".to_vec();
        let target = b"0123456789".to_vec();
        let craft = |ops: &[u8]| {
            let mut d = create_delta_with_block_size(&base, &target, 64);
            d.truncate(HEADER_LEN);
            d.extend_from_slice(ops);
            d
        };
        // Copy far outside the base.
        let mut ops = vec![OP_COPY];
        ops.extend_from_slice(&1_000_000u64.to_le_bytes());
        ops.extend_from_slice(&10u64.to_le_bytes());
        assert!(matches!(
            stream_apply(&base, &craft(&ops)).0,
            Err(DeltaError::Invalid(_))
        ));
        // Copy starting in bounds but running past the end.
        let mut ops = vec![OP_COPY];
        ops.extend_from_slice(&5u64.to_le_bytes());
        ops.extend_from_slice(&10u64.to_le_bytes());
        assert!(stream_apply(&base, &craft(&ops)).0.is_err());
        // Zero-length copy and literal ops.
        let mut ops = vec![OP_COPY];
        ops.extend_from_slice(&0u64.to_le_bytes());
        ops.extend_from_slice(&0u64.to_le_bytes());
        assert!(stream_apply(&base, &craft(&ops)).0.is_err());
        let mut ops = vec![OP_LITERAL];
        ops.extend_from_slice(&0u64.to_le_bytes());
        assert!(stream_apply(&base, &craft(&ops)).0.is_err());
        // Literal claiming more than the target.
        let mut ops = vec![OP_LITERAL];
        ops.extend_from_slice(&11u64.to_le_bytes());
        ops.extend_from_slice(b"0123456789X");
        assert!(stream_apply(&base, &craft(&ops)).0.is_err());
        // Unknown op tag.
        assert!(stream_apply(&base, &craft(&[0x7f])).0.is_err());
    }
}
