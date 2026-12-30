//! REFERENCE / FALLBACK implementation — not the production path.
//!
//! Our own cryptographic primitives, implemented from their public
//! specifications, std only: SHA-256 and SHA-512/384 (FIPS 180-4),
//! HMAC/HKDF (RFC 2104/5869), X25519 (RFC 7748), and
//! ChaCha20-Poly1305 AEAD (RFC 8439).
//!
//! Since the ADR 0002 crypto migration (docs/DEPENDENCY_AUDIT.md step
//! 1), production code calls the audited pure-Rust crates behind
//! [`super`] (`sha2`/`hmac`/`hkdf`, `chacha20poly1305`,
//! `x25519-dalek`). This module is kept, clearly labeled, as an
//! offline-verifiable reference and fallback: the dual-run tests in
//! [`super`] check the crate-backed API against this implementation
//! and the RFC vectors, so a future crate problem can be diagnosed
//! (or reverted) against code we fully understand. Do not call this
//! module from new production code.
//!
//! Written for correctness against the RFC test vectors;
//! constant-time discipline is applied to secret-dependent operations
//! where practical in safe Rust (field arithmetic uses fixed limb
//! counts and branchless conditional swaps; tag comparison is
//! constant-time).

// ---------------------------------------------------------------- SHA-256

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append length without counting it in total_len.
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

/// One-shot SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// HKDF-SHA256 (RFC 5869): extract with `salt` (zeros if empty), expand
/// with `info` to `len` bytes.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let zero_salt = [0u8; 32];
    let salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let prk = hmac_sha256(salt, ikm);
    let mut okm = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < len {
        let mut data = t.clone();
        data.extend_from_slice(info);
        data.push(counter);
        t = hmac_sha256(&prk, &data).to_vec();
        okm.extend_from_slice(&t);
        counter += 1;
    }
    okm.truncate(len);
    okm
}

// ------------------------------------------------------------ SHA-512/384

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Streaming SHA-512 hasher; [`Sha512::new_sha384`] selects the
/// SHA-384 initial values (the caller truncates the output to 48
/// bytes, or uses [`Sha512::finalize_sha384`]).
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667f3bcc908,
                0xbb67ae8584caa73b,
                0x3c6ef372fe94f82b,
                0xa54ff53a5f1d36f1,
                0x510e527fade682d1,
                0x9b05688c2b3e6c1f,
                0x1f83d9abfb41bd6b,
                0x5be0cd19137e2179,
            ],
            buf: [0; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn new_sha384() -> Self {
        Self {
            state: [
                0xcbbb9d5dc1059ed8,
                0x629a292a367cd507,
                0x9159015a3070dd17,
                0x152fecd8f70e5939,
                0x67332667ffc00b31,
                0x8eb44a8768581511,
                0xdb0c2e0d64f98fa7,
                0x47b5481dbefa4fa4,
            ],
            buf: [0; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 128 {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[..128]);
            self.compress(&block);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = (self.total_len as u128).wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 112 {
            self.update(&[0]);
        }
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 64];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// SHA-384 output: the first 48 bytes of the SHA-512-family state
    /// started from the SHA-384 IV. Only meaningful on a hasher from
    /// [`Sha512::new_sha384`].
    pub fn finalize_sha384(self) -> [u8; 48] {
        self.finalize()[..48].try_into().expect("48-byte prefix")
    }

    fn compress(&mut self, block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

/// One-shot SHA-512.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

/// One-shot SHA-384.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha512::new_sha384();
    h.update(data);
    h.finalize_sha384()
}

/// HMAC-SHA384 (RFC 2104, block size 128).
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let mut key_block = [0u8; 128];
    if key.len() > 128 {
        key_block[..48].copy_from_slice(&sha384(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha512::new_sha384();
    let ipad: Vec<u8> = key_block.iter().map(|b| b ^ 0x36).collect();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize_sha384();
    let mut outer = Sha512::new_sha384();
    let opad: Vec<u8> = key_block.iter().map(|b| b ^ 0x5c).collect();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize_sha384()
}

// ----------------------------------------------------------------- X25519
//
// Field arithmetic mod p = 2^255 - 19 with four 64-bit limbs.
// 2^256 ≡ 38 (mod p), which makes reduction of a 512-bit product cheap.

type Fe = [u64; 4];

const P: Fe = [
    0xffff_ffff_ffff_ffed,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x7fff_ffff_ffff_ffff,
];

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    // carry out of bit 255: value >= 2^256 ≡ 38.
    let mut r = out;
    let mut c = carry * 38;
    for limb in r.iter_mut() {
        let v = *limb as u128 + c;
        *limb = v as u64;
        c = v >> 64;
    }
    fe_reduce(&r)
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let v = a[i] as i128 - b[i] as i128 - borrow;
        if v < 0 {
            out[i] = (v + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = v as u64;
            borrow = 0;
        }
    }
    if borrow == 1 {
        // Negative: add p back.
        let mut carry = 0u128;
        for i in 0..4 {
            let v = out[i] as u128 + P[i] as u128 + carry;
            out[i] = v as u64;
            carry = v >> 64;
        }
    }
    fe_reduce(&out)
}

/// Reduce a value < 2^256 (top bit may be set) to canonical form < p.
fn fe_reduce(a: &Fe) -> Fe {
    let mut r = *a;
    // Fold bit 255 and above: 2^255 ≡ 19.
    let top = r[3] >> 63;
    r[3] &= 0x7fff_ffff_ffff_ffff;
    let mut c = top as u128 * 19;
    for limb in r.iter_mut() {
        let v = *limb as u128 + c;
        *limb = v as u64;
        c = v >> 64;
    }
    if c > 0 {
        // Overflowed past 2^256 again (only when r was near 2^256).
        let mut c2 = c * 38;
        for limb in r.iter_mut() {
            let v = *limb as u128 + c2;
            *limb = v as u64;
            c2 = v >> 64;
        }
    }
    // Conditional subtract p.
    let mut diff = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let v = r[i] as i128 - P[i] as i128 - borrow;
        if v < 0 {
            diff[i] = (v + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            diff[i] = v as u64;
            borrow = 0;
        }
    }
    if borrow == 0 {
        diff
    } else {
        r
    }
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut prod = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = a[i] as u128 * b[j] as u128 + prod[i + j] as u128 + carry;
            prod[i + j] = v as u64;
            carry = v >> 64;
        }
        prod[i + 4] = carry as u64;
    }
    // Fold high half: 2^256 ≡ 38.
    let mut r = [prod[0], prod[1], prod[2], prod[3]];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = r[i] as u128 + prod[i + 4] as u128 * 38 + carry;
        r[i] = v as u64;
        carry = v >> 64;
    }
    // carry < 38ish; fold again.
    let mut c = carry * 38;
    for limb in r.iter_mut() {
        let v = *limb as u128 + c;
        *limb = v as u64;
        c = v >> 64;
    }
    fe_reduce(&r)
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_inv(a: &Fe) -> Fe {
    // a^(p-2) by square-and-multiply over the exponent bits.
    let exp: Fe = [
        0xffff_ffff_ffff_ffeb,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
    ];
    let mut result: Fe = [1, 0, 0, 0];
    for i in (0..255).rev() {
        result = fe_sq(&result);
        let bit = (exp[i / 64] >> (i % 64)) & 1;
        if bit == 1 {
            result = fe_mul(&result, a);
        }
    }
    result
}

fn fe_cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..4 {
        let t = mask & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    }
    out[3] &= 0x7fff_ffff_ffff_ffff; // mask top bit per RFC 7748
    fe_reduce(&out)
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let r = fe_reduce(a);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    out
}

/// X25519 key exchange (RFC 7748). `secret` is clamped internally.
/// Returns the shared secret; callers must reject an all-zero result
/// (small-order peer public key) before using it.
pub fn x25519(secret: &[u8; 32], peer_public: &[u8; 32]) -> [u8; 32] {
    let mut k = *secret;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = fe_from_bytes(peer_public);
    let mut x2: Fe = [1, 0, 0, 0];
    let mut z2: Fe = [0; 4];
    let mut x3 = x1;
    let mut z3: Fe = [1, 0, 0, 0];
    let mut swap = 0u64;
    let a24: Fe = [121_665, 0, 0, 0]; // (486662 - 2) / 4

    for t in (0..255).rev() {
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        fe_cswap(&mut x2, &mut x3, swap);
        fe_cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = fe_add(&x2, &z2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3);
        let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        x3 = fe_sq(&fe_add(&da, &cb));
        z3 = fe_mul(&x1, &fe_sq(&fe_sub(&da, &cb)));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    fe_cswap(&mut x2, &mut x3, swap);
    fe_cswap(&mut z2, &mut z3, swap);
    fe_to_bytes(&fe_mul(&x2, &fe_inv(&z2)))
}

/// X25519 public key for `secret` (base point u = 9).
pub fn x25519_base(secret: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(secret, &base)
}

// ------------------------------------------------------- ChaCha20-Poly1305

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let constants: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&constants);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut working = state;
    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = working[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    let mut counter = counter;
    for chunk in data.chunks_mut(64) {
        let keystream = chacha20_block(key, counter, nonce);
        for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= k;
        }
        counter += 1;
    }
}

/// Poly1305 one-time authenticator (RFC 8439 §2.5), 26-bit limbs.
fn poly1305_mac(msg: &[u8], key: &[u8; 32]) -> [u8; 16] {
    let load26 = |bytes: &[u8], shift: u32| -> u64 {
        let mut buf = [0u8; 8];
        let n = bytes.len().min(8);
        buf[..n].copy_from_slice(&bytes[..n]);
        (u64::from_le_bytes(buf) >> shift) & 0x3ff_ffff
    };
    let r_bytes = &key[..16];
    // Clamp r: r &= 0x0ffffffc0ffffffc0ffffffc0fffffff
    let mut r_clamped = [0u8; 16];
    r_clamped.copy_from_slice(r_bytes);
    r_clamped[3] &= 15;
    r_clamped[7] &= 15;
    r_clamped[11] &= 15;
    r_clamped[15] &= 15;
    r_clamped[4] &= 252;
    r_clamped[8] &= 252;
    r_clamped[12] &= 252;
    let r = [
        load26(&r_clamped[0..], 0),
        load26(&r_clamped[3..], 2),
        load26(&r_clamped[6..], 4),
        load26(&r_clamped[9..], 6),
        load26(&r_clamped[12..], 8),
    ];
    let s = [r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
    let mut acc = [0u64; 5];

    for block in msg.chunks(16) {
        let mut padded = [0u8; 17];
        padded[..block.len()].copy_from_slice(block);
        padded[block.len()] = 1;
        let n = [
            load26(&padded[0..], 0),
            load26(&padded[3..], 2),
            load26(&padded[6..], 4),
            load26(&padded[9..], 6),
            load26(&padded[12..], 8),
        ];
        for i in 0..5 {
            acc[i] += n[i];
        }
        // acc *= r (mod 2^130 - 5)
        let mut d = [0u128; 5];
        d[0] = acc[0] as u128 * r[0] as u128
            + acc[1] as u128 * s[3] as u128
            + acc[2] as u128 * s[2] as u128
            + acc[3] as u128 * s[1] as u128
            + acc[4] as u128 * s[0] as u128;
        d[1] = acc[0] as u128 * r[1] as u128
            + acc[1] as u128 * r[0] as u128
            + acc[2] as u128 * s[3] as u128
            + acc[3] as u128 * s[2] as u128
            + acc[4] as u128 * s[1] as u128;
        d[2] = acc[0] as u128 * r[2] as u128
            + acc[1] as u128 * r[1] as u128
            + acc[2] as u128 * r[0] as u128
            + acc[3] as u128 * s[3] as u128
            + acc[4] as u128 * s[2] as u128;
        d[3] = acc[0] as u128 * r[3] as u128
            + acc[1] as u128 * r[2] as u128
            + acc[2] as u128 * r[1] as u128
            + acc[3] as u128 * r[0] as u128
            + acc[4] as u128 * s[3] as u128;
        d[4] = acc[0] as u128 * r[4] as u128
            + acc[1] as u128 * r[3] as u128
            + acc[2] as u128 * r[2] as u128
            + acc[3] as u128 * r[1] as u128
            + acc[4] as u128 * r[0] as u128;
        // Partial reduction.
        let mut c = (d[0] >> 26) as u64;
        acc[0] = d[0] as u64 & 0x3ff_ffff;
        d[1] += c as u128;
        c = (d[1] >> 26) as u64;
        acc[1] = d[1] as u64 & 0x3ff_ffff;
        d[2] += c as u128;
        c = (d[2] >> 26) as u64;
        acc[2] = d[2] as u64 & 0x3ff_ffff;
        d[3] += c as u128;
        c = (d[3] >> 26) as u64;
        acc[3] = d[3] as u64 & 0x3ff_ffff;
        d[4] += c as u128;
        c = (d[4] >> 26) as u64;
        acc[4] = d[4] as u64 & 0x3ff_ffff;
        acc[0] += c * 5;
        c = acc[0] >> 26;
        acc[0] &= 0x3ff_ffff;
        acc[1] += c;
    }

    // Full carry propagation.
    let mut c = acc[1] >> 26;
    acc[1] &= 0x3ff_ffff;
    acc[2] += c;
    c = acc[2] >> 26;
    acc[2] &= 0x3ff_ffff;
    acc[3] += c;
    c = acc[3] >> 26;
    acc[3] &= 0x3ff_ffff;
    acc[4] += c;
    c = acc[4] >> 26;
    acc[4] &= 0x3ff_ffff;
    acc[0] += c * 5;
    c = acc[0] >> 26;
    acc[0] &= 0x3ff_ffff;
    acc[1] += c;

    // Compute acc + -p and select: if acc >= p use acc - p.
    let mut g = [0u64; 5];
    let mut borrow: i64;
    // g = acc + 5 - 2^130
    let mut t = acc[0] as i64 + 5;
    g[0] = (t & 0x3ff_ffff) as u64;
    borrow = t >> 26;
    for i in 1..5 {
        t = acc[i] as i64 + borrow;
        g[i] = (t & 0x3ff_ffff) as u64;
        borrow = t >> 26;
    }
    // If acc < p then borrow (t) ends negative-ish: select acc, else g.
    // mask = 0 if acc >= p (use g), all-ones if acc < p (use acc).
    let mask = if borrow > 0 { 0u64 } else { u64::MAX };
    let nmask = !mask;
    for i in 0..5 {
        acc[i] = (acc[i] & mask) | (g[i] & nmask);
    }

    // Serialize acc mod 2^128 and add s (key[16..32]).
    let f0 = acc[0] | (acc[1] << 26);
    let f1 = (acc[1] >> 6) | (acc[2] << 20);
    let f2 = (acc[2] >> 12) | (acc[3] << 14);
    let f3 = (acc[3] >> 18) | (acc[4] << 8);
    let mut out = [0u8; 16];
    let words = [f0, f1, f2, f3];
    let mut carry = 0u64;
    for i in 0..4 {
        let s_word = u32::from_le_bytes(key[16 + i * 4..20 + i * 4].try_into().unwrap()) as u64;
        let v = (words[i] & 0xffff_ffff) + s_word + carry;
        out[i * 4..i * 4 + 4].copy_from_slice(&(v as u32).to_le_bytes());
        carry = v >> 32;
    }
    out
}

fn poly1305_key_gen(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha20_block(key, 0, nonce);
    block[..32].try_into().unwrap()
}

fn aead_mac_data(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(aad);
    while data.len() % 16 != 0 {
        data.push(0);
    }
    data.extend_from_slice(ciphertext);
    while (data.len() - ((aad.len() + 15) / 16 * 16)) % 16 != 0 {
        data.push(0);
    }
    data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    data
}

/// ChaCha20-Poly1305 encrypt (RFC 8439 §2.8). Returns ciphertext || tag.
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Vec<u8> {
    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, nonce, 1, &mut ciphertext);
    let poly_key = poly1305_key_gen(key, nonce);
    let tag = poly1305_mac(&aead_mac_data(aad, &ciphertext), &poly_key);
    ciphertext.extend_from_slice(&tag);
    ciphertext
}

/// ChaCha20-Poly1305 decrypt. Input is ciphertext || tag.
/// Returns `None` if authentication fails.
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - 16);
    let poly_key = poly1305_key_gen(key, nonce);
    let expected = poly1305_mac(&aead_mac_data(aad, ciphertext), &poly_key);
    // Constant-time tag comparison.
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, nonce, 1, &mut plaintext);
    Some(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        crate::text::hex_encode(bytes)
    }
    use crate::text::unhex;
    fn arr32(s: &str) -> [u8; 32] {
        unhex(s).try_into().unwrap()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Streaming in odd chunks matches one-shot.
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let mut h = Sha256::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), sha256(&data));
    }

    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf_sha256(&ikm, &salt, &info, 42);
        assert_eq!(
            hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn x25519_rfc7748() {
        // RFC 7748 section 6.1: Alice's key pair.
        let alice_secret =
            arr32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_public =
            arr32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(x25519_base(&alice_secret), alice_public);

        // RFC 7748 section 5.2 test vector.
        let scalar = arr32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = arr32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            hex(&x25519(&scalar, &u)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );

        // DH agreement: both sides derive the same non-zero secret.
        let b_secret = arr32("5dab087ebb8a30948d1b3e5a6c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d");
        let a_pub = x25519_base(&alice_secret);
        let b_pub = x25519_base(&b_secret);
        assert_eq!(x25519(&alice_secret, &b_pub), x25519(&b_secret, &a_pub));
        assert_ne!(x25519(&alice_secret, &b_pub), [0u8; 32]);
    }

    #[test]
    fn chacha20_poly1305_rfc8439() {
        // RFC 8439 §2.8.2 AEAD example.
        let key = arr32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = chacha20_poly1305_encrypt(&key, &nonce, plaintext, &aad);
        assert_eq!(
            hex(&sealed[sealed.len() - 16..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
        assert_eq!(hex(&sealed[..16]), "d31a8d34648e60db7b86afbc53ef7ec2");
        let opened = chacha20_poly1305_decrypt(&key, &nonce, &sealed, &aad).unwrap();
        assert_eq!(opened, plaintext);
        // Tampering is rejected.
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &bad, &aad).is_none());
        let mut bad_tag = sealed.clone();
        let n = bad_tag.len();
        bad_tag[n - 1] ^= 1;
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &bad_tag, &aad).is_none());
        assert!(chacha20_poly1305_decrypt(&key, &nonce, &sealed, b"wrong aad").is_none());
        // Empty plaintext round-trip.
        let sealed_empty = chacha20_poly1305_encrypt(&key, &nonce, b"", b"");
        assert_eq!(sealed_empty.len(), 16);
        assert_eq!(
            chacha20_poly1305_decrypt(&key, &nonce, &sealed_empty, b"").unwrap(),
            Vec::<u8>::new()
        );
    }
}
