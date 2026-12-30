//! Our own AES (FIPS 197) block encryption, AES-GCM AEAD (NIST SP
//! 800-38D), AES-CMAC (RFC 4493), and AES-CCM AEAD (RFC 3610),
//! implemented from the specifications, std only.
//!
//! Status after the ADR 0002 crypto migration
//! (docs/DEPENDENCY_AUDIT.md step 1):
//! - AES-GCM here is REFERENCE / FALLBACK only. Production GCM goes
//!   through the audited `aes-gcm` crate behind [`super`]; the
//!   dual-run tests there check it against this implementation and
//!   the NIST vectors. Do not call the GCM functions here from new
//!   production code.
//! - AES block encryption, AES-CMAC, and AES-CCM here are also
//!   reference/fallback only: production uses the RustCrypto
//!   `aes` block cipher under our CMAC/CCM constructions in
//!   [`super`], dual-run tested against this implementation.
//!
//! Only the forward cipher is implemented: GCM/CCM are counter-mode
//! constructions and CMAC is a CBC-MAC, so decryption also only needs
//! block encryption. Key sizes 128, 192, and 256 bits are supported;
//! TLS uses 128/256, SMB 3.x signing/encryption uses 128 (CMAC/CCM/GCM).
//!
//! Honest limits: this is a straightforward table-free implementation
//! (the S-box is computed from GF(2^8) arithmetic, GHASH multiplication
//! is bit-by-bit). It is not constant-time with respect to cache or
//! branch timing and is much slower than AES-NI. Tag comparison is
//! constant-time.

/// AES forward cipher with an expanded key schedule.
pub struct Aes {
    round_keys: Vec<[u8; 16]>,
}

impl Aes {
    /// Expand a 16-, 24-, or 32-byte key. `None` for other lengths.
    pub fn new(key: &[u8]) -> Option<Self> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        let nr = nk + 6;
        let sbox = sbox();
        let mut words: Vec<[u8; 4]> = Vec::with_capacity(4 * (nr + 1));
        for i in 0..nk {
            words.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let mut rcon = 1u8;
        for i in nk..4 * (nr + 1) {
            let mut temp = words[i - 1];
            if i % nk == 0 {
                // RotWord, SubWord, xor round constant.
                temp = [
                    sbox[temp[1] as usize] ^ rcon,
                    sbox[temp[2] as usize],
                    sbox[temp[3] as usize],
                    sbox[temp[0] as usize],
                ];
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                temp = [
                    sbox[temp[0] as usize],
                    sbox[temp[1] as usize],
                    sbox[temp[2] as usize],
                    sbox[temp[3] as usize],
                ];
            }
            let prev = words[i - nk];
            words.push([
                prev[0] ^ temp[0],
                prev[1] ^ temp[1],
                prev[2] ^ temp[2],
                prev[3] ^ temp[3],
            ]);
        }
        let round_keys = words
            .chunks_exact(4)
            .map(|c| {
                let mut rk = [0u8; 16];
                for (j, word) in c.iter().enumerate() {
                    rk[4 * j..4 * j + 4].copy_from_slice(word);
                }
                rk
            })
            .collect();
        Some(Self { round_keys })
    }

    /// Encrypt one 16-byte block (FIPS 197 §5.1). State is column-major:
    /// byte `4*c + r` is row `r`, column `c`, matching the input order.
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let sbox = sbox();
        let nr = self.round_keys.len() - 1;
        let mut state = *block;
        add_round_key(&mut state, &self.round_keys[0]);
        for round in 1..nr {
            sub_bytes(&mut state, &sbox);
            shift_rows(&mut state);
            mix_columns(&mut state);
            add_round_key(&mut state, &self.round_keys[round]);
        }
        sub_bytes(&mut state, &sbox);
        shift_rows(&mut state);
        add_round_key(&mut state, &self.round_keys[nr]);
        state
    }
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= round_key[i];
    }
}

fn sub_bytes(state: &mut [u8; 16], sbox: &[u8; 256]) {
    for byte in state.iter_mut() {
        *byte = sbox[*byte as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for r in 0..4 {
        for c in 0..4 {
            state[4 * c + r] = old[4 * ((c + r) % 4) + r];
        }
    }
}

/// Multiply by x modulo the AES polynomial x^8+x^4+x^3+x+1.
fn xtime(mut v: u8) -> u8 {
    let carry = v & 0x80;
    v <<= 1;
    if carry != 0 {
        v ^= 0x1b;
    }
    v
}

fn mix_columns(state: &mut [u8; 16]) {
    for c in 0..4 {
        let s = [
            state[4 * c],
            state[4 * c + 1],
            state[4 * c + 2],
            state[4 * c + 3],
        ];
        state[4 * c] = xtime(s[0]) ^ xtime(s[1]) ^ s[1] ^ s[2] ^ s[3];
        state[4 * c + 1] = s[0] ^ xtime(s[1]) ^ xtime(s[2]) ^ s[2] ^ s[3];
        state[4 * c + 2] = s[0] ^ s[1] ^ xtime(s[2]) ^ xtime(s[3]) ^ s[3];
        state[4 * c + 3] = xtime(s[0]) ^ s[0] ^ s[1] ^ s[2] ^ xtime(s[3]);
    }
}

/// The AES S-box, computed as the GF(2^8) multiplicative inverse
/// followed by the affine transform (FIPS 197 §5.1.1), rather than
/// embedding a 256-entry table that could hide a transcription error.
fn sbox() -> [u8; 256] {
    // exp/log tables with generator 3.
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x = 1u8;
    for i in 0..255 {
        exp[i] = x;
        log[x as usize] = i as u8;
        x ^= xtime(x); // multiply by 3 = x*2 ^ x
    }
    for i in 255..512 {
        exp[i] = exp[i - 255];
    }
    let mut table = [0u8; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let inv = if i == 0 {
            0
        } else {
            exp[255 - log[i] as usize]
        };
        *slot = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
    }
    table
}

// ------------------------------------------------------------------- GCM

/// GHASH multiplication in GF(2^128) with the GCM polynomial
/// x^128 + x^7 + x^2 + x + 1, in the bit-reflected convention of
/// SP 800-38D §6.3 (Algorithm 1 there). Bit-by-bit: simple and
/// obviously correct, not fast.
fn ghash_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        if (x[i / 8] >> (7 - (i % 8))) & 1 == 1 {
            for j in 0..16 {
                z[j] ^= v[j];
            }
        }
        let lsb = v[15] & 1;
        // v >>= 1 as a 128-bit big-endian integer.
        let mut carry = 0u8;
        for byte in v.iter_mut() {
            let next_carry = (*byte & 1) << 7;
            *byte = (*byte >> 1) | carry;
            carry = next_carry;
        }
        if lsb == 1 {
            v[0] ^= 0xe1; // R = 11100001 || 0^120
        }
    }
    z
}

fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut absorb = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            for i in 0..16 {
                y[i] ^= block[i];
            }
            y = ghash_mul(&y, h);
        }
    };
    absorb(aad);
    absorb(ciphertext);
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    for i in 0..16 {
        y[i] ^= len_block[i];
    }
    ghash_mul(&y, h)
}

/// Counter-mode encryption starting at inc32(J0), where
/// J0 = nonce || 0x00000001 for the 96-bit nonces TLS uses.
fn gctr(aes: &Aes, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter = 2u32; // inc32(J0)
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&counter.to_be_bytes());
        counter = counter.wrapping_add(1);
        let keystream = aes.encrypt_block(&block);
        out.extend(chunk.iter().zip(keystream.iter()).map(|(a, b)| a ^ b));
    }
    out
}

fn gcm_tag(aes: &Aes, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let h = aes.encrypt_block(&[0u8; 16]);
    let s = ghash(&h, aad, ciphertext);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mask = aes.encrypt_block(&j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ mask[i];
    }
    tag
}

/// AES-GCM seal with a 96-bit nonce: returns ciphertext || 16-byte tag.
/// `None` if the key length is not 16/24/32 or the nonce is not 12 bytes.
pub fn aes_gcm_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let aes = Aes::new(key)?;
    let nonce: &[u8; 12] = nonce.try_into().ok()?;
    let mut out = gctr(&aes, nonce, plaintext);
    let tag = gcm_tag(&aes, nonce, aad, &out);
    out.extend_from_slice(&tag);
    Some(out)
}

/// AES-GCM open of ciphertext || tag. `None` on authentication failure
/// or bad key/nonce lengths.
pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let aes = Aes::new(key)?;
    let nonce: &[u8; 12] = nonce.try_into().ok()?;
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - 16);
    let expected = gcm_tag(&aes, nonce, aad, ciphertext);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    Some(gctr(&aes, nonce, ciphertext))
}

// ------------------------------------------------------------------ CMAC

/// Double a 128-bit block in GF(2^128) with the CMAC polynomial
/// x^128 + x^7 + x^2 + x + 1 (RFC 4493 §2.3, `dbl`).
fn cmac_dbl(block: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (block[i] << 1) | carry;
        carry = block[i] >> 7;
    }
    if carry != 0 {
        out[15] ^= 0x87; // Rb
    }
    out
}

/// AES-CMAC (RFC 4493): 16-byte tag over `msg`. This is the SMB 3.0 /
/// 3.0.2 (and default 3.1.1) message-signing MAC. `None` if the key
/// length is not 16/24/32.
pub fn aes_cmac(key: &[u8], msg: &[u8]) -> Option<[u8; 16]> {
    let aes = Aes::new(key)?;
    // Subkeys K1, K2 from L = AES_K(0^128).
    let l = aes.encrypt_block(&[0u8; 16]);
    let k1 = cmac_dbl(&l);
    let k2 = cmac_dbl(&k1);
    // Last block: complete blocks use K1; a partial (or empty) final
    // block is 10*-padded and uses K2.
    let (body, last) = if !msg.is_empty() && msg.len() % 16 == 0 {
        let (body, last) = msg.split_at(msg.len() - 16);
        let mut block = [0u8; 16];
        block.copy_from_slice(last);
        for i in 0..16 {
            block[i] ^= k1[i];
        }
        (body, block)
    } else {
        let split = msg.len() / 16 * 16;
        let (body, rest) = msg.split_at(split);
        let mut block = [0u8; 16];
        block[..rest.len()].copy_from_slice(rest);
        block[rest.len()] = 0x80;
        for i in 0..16 {
            block[i] ^= k2[i];
        }
        (body, block)
    };
    let mut x = [0u8; 16];
    for chunk in body.chunks_exact(16) {
        for i in 0..16 {
            x[i] ^= chunk[i];
        }
        x = aes.encrypt_block(&x);
    }
    for i in 0..16 {
        x[i] ^= last[i];
    }
    Some(aes.encrypt_block(&x))
}

// ------------------------------------------------------------------- CCM

/// AES-CCM (RFC 3610) with an explicit tag length (even, 4..=16).
/// Returns ciphertext || tag. Nonce must be 7..=13 bytes; SMB 3.x
/// uses an 11-byte nonce and a 16-byte tag.
fn aes_ccm_encrypt_tag(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    tag_len: usize,
) -> Option<Vec<u8>> {
    let aes = Aes::new(key)?;
    if !(7..=13).contains(&nonce.len()) || !(4..=16).contains(&tag_len) || tag_len % 2 != 0 {
        return None;
    }
    let q = 15 - nonce.len(); // length-field size in bytes
    if q < 8 && plaintext.len() as u64 >= 1u64 << (8 * q) {
        return None;
    }
    let tag = ccm_cbc_mac(&aes, nonce, plaintext, aad, tag_len);
    let mut out = ccm_ctr(&aes, nonce, plaintext);
    // Tag is masked with S_0 = AES_K(counter block 0).
    let s0 = aes.encrypt_block(&ccm_counter_block(nonce, 0));
    out.extend(tag.iter().zip(s0.iter()).map(|(a, b)| a ^ b));
    Some(out)
}

fn ccm_counter_block(nonce: &[u8], counter: u64) -> [u8; 16] {
    let q = 15 - nonce.len();
    let mut block = [0u8; 16];
    block[0] = (q - 1) as u8; // flags: reserved 0, L' = q-1
    block[1..1 + nonce.len()].copy_from_slice(nonce);
    block[16 - q..].copy_from_slice(&counter.to_be_bytes()[8 - q..]);
    block
}

fn ccm_ctr(aes: &Aes, nonce: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks(16).enumerate() {
        let keystream = aes.encrypt_block(&ccm_counter_block(nonce, i as u64 + 1));
        out.extend(chunk.iter().zip(keystream.iter()).map(|(a, b)| a ^ b));
    }
    out
}

/// CBC-MAC half of CCM: B_0 (flags/nonce/length), then the encoded
/// AAD, then the plaintext, each zero-padded to a block boundary.
fn ccm_cbc_mac(aes: &Aes, nonce: &[u8], plaintext: &[u8], aad: &[u8], tag_len: usize) -> Vec<u8> {
    let q = 15 - nonce.len();
    let mut b0 = [0u8; 16];
    b0[0] =
        (if aad.is_empty() { 0 } else { 0x40 }) | (((tag_len - 2) / 2) as u8) << 3 | (q - 1) as u8;
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    b0[16 - q..].copy_from_slice(&(plaintext.len() as u64).to_be_bytes()[8 - q..]);
    let mut x = aes.encrypt_block(&b0);
    let mut absorb = |data: &[u8]| {
        for chunk in data.chunks(16) {
            for (i, byte) in chunk.iter().enumerate() {
                x[i] ^= byte;
            }
            x = aes.encrypt_block(&x);
        }
    };
    if !aad.is_empty() {
        // AAD length encoding (RFC 3610 §2.2).
        let mut encoded = Vec::with_capacity(aad.len() + 10);
        if aad.len() < 0xff00 {
            encoded.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        } else if aad.len() <= u32::MAX as usize {
            encoded.extend_from_slice(&[0xff, 0xfe]);
            encoded.extend_from_slice(&(aad.len() as u32).to_be_bytes());
        } else {
            encoded.extend_from_slice(&[0xff, 0xff]);
            encoded.extend_from_slice(&(aad.len() as u64).to_be_bytes());
        }
        encoded.extend_from_slice(aad);
        absorb(&encoded);
    }
    absorb(plaintext);
    x[..tag_len].to_vec()
}

/// AES-CCM seal with a 16-byte tag: ciphertext || tag. SMB 3.0/3.0.2
/// encryption (and a 3.1.1 cipher option) uses this with an 11-byte
/// nonce. `None` on bad key/nonce lengths.
pub fn aes_ccm_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    aes_ccm_encrypt_tag(key, nonce, plaintext, aad, 16)
}

/// AES-CCM open of ciphertext || 16-byte tag. `None` on
/// authentication failure or bad key/nonce lengths.
pub fn aes_ccm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let aes = Aes::new(key)?;
    if !(7..=13).contains(&nonce.len()) || ciphertext_and_tag.len() < 16 {
        return None;
    }
    let (ciphertext, masked_tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - 16);
    // Same length-field bound as encrypt: refuse rather than
    // wrap the counter/length encoding on an over-long input.
    let q = 15 - nonce.len();
    if q < 8 && ciphertext.len() as u64 >= 1u64 << (8 * q) {
        return None;
    }
    let plaintext = ccm_ctr(&aes, nonce, ciphertext);
    let expected = ccm_cbc_mac(&aes, nonce, &plaintext, aad, 16);
    let s0 = aes.encrypt_block(&ccm_counter_block(nonce, 0));
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= (expected[i] ^ s0[i]) ^ masked_tag[i];
    }
    if diff != 0 {
        return None;
    }
    Some(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::unhex;

    #[test]
    fn fips197_block_vectors() {
        // FIPS 197 Appendix C.
        let pt: [u8; 16] = unhex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        let aes128 = Aes::new(&unhex("000102030405060708090a0b0c0d0e0f")).unwrap();
        assert_eq!(
            aes128.encrypt_block(&pt).to_vec(),
            unhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        );
        let aes192 = Aes::new(&unhex("000102030405060708090a0b0c0d0e0f1011121314151617")).unwrap();
        assert_eq!(
            aes192.encrypt_block(&pt).to_vec(),
            unhex("dda97ca4864cdfe06eaf70a0ec0d7191")
        );
        let aes256 = Aes::new(&unhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ))
        .unwrap();
        assert_eq!(
            aes256.encrypt_block(&pt).to_vec(),
            unhex("8ea2b7ca516745bfeafc49904b496089")
        );
        assert!(Aes::new(&[0u8; 15]).is_none());
    }

    #[test]
    fn nist_gcm_vectors() {
        // McGrew & Viega GCM test cases (also SP 800-38D examples),
        // cross-checked against OpenSSL.
        let cases: &[(&str, &str, &str, &str, &str)] = &[
            // key, iv, plaintext, aad, ciphertext||tag
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "58e2fccefa7e3061367f1d57a4e7455a",
            ),
            (
                "00000000000000000000000000000000",
                "000000000000000000000000",
                "00000000000000000000000000000000",
                "",
                "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "530f8afbc74536b9a963b4f1c4cb738b",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "000000000000000000000000",
                "00000000000000000000000000000000",
                "",
                "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919",
            ),
            (
                "feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47",
            ),
            (
                "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b",
            ),
        ];
        for (key, iv, pt, aad, expected) in cases {
            let sealed = aes_gcm_encrypt(&unhex(key), &unhex(iv), &unhex(pt), &unhex(aad)).unwrap();
            assert_eq!(sealed, unhex(expected), "key {key}");
            let opened = aes_gcm_decrypt(&unhex(key), &unhex(iv), &sealed, &unhex(aad)).unwrap();
            assert_eq!(opened, unhex(pt));
            // Tampered tag, ciphertext, and AAD all fail.
            let mut bad = sealed.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(aes_gcm_decrypt(&unhex(key), &unhex(iv), &bad, &unhex(aad)).is_none());
            if !pt.is_empty() {
                let mut bad = sealed.clone();
                bad[0] ^= 1;
                assert!(aes_gcm_decrypt(&unhex(key), &unhex(iv), &bad, &unhex(aad)).is_none());
            }
            assert!(aes_gcm_decrypt(&unhex(key), &unhex(iv), &sealed, b"wrong aad").is_none());
        }
        // Bad lengths.
        assert!(aes_gcm_encrypt(&[0u8; 15], &[0u8; 12], b"x", b"").is_none());
        assert!(aes_gcm_encrypt(&[0u8; 16], &[0u8; 11], b"x", b"").is_none());
        assert!(aes_gcm_decrypt(&[0u8; 16], &[0u8; 12], &[0u8; 15], b"").is_none());
    }

    #[test]
    fn rfc4493_cmac_vectors() {
        // RFC 4493 §4 examples (AES-128), cross-checked with OpenSSL.
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let cases: &[(&str, &str)] = &[
            ("", "bb1d6929e95937287fa37d129b756746"),
            (
                "6bc1bee22e409f96e93d7e117393172a",
                "070a16b46b4d4144f79bdd9dd04a287c",
            ),
            (
                "6bc1bee22e409f96e93d7e117393172a\
                 ae2d8a571e03ac9c9eb76fac45af8e51\
                 30c81c46a35ce411",
                "dfa66747de9ae63030ca32611497c827",
            ),
            (
                "6bc1bee22e409f96e93d7e117393172a\
                 ae2d8a571e03ac9c9eb76fac45af8e51\
                 30c81c46a35ce411e5fbc1191a0a52ef\
                 f69f2445df4f9b17ad2b417be66c3710",
                "51f0bebf7e3b9d92fc49741779363cfe",
            ),
        ];
        for (msg, expected) in cases {
            assert_eq!(
                aes_cmac(&key, &unhex(msg)).unwrap().to_vec(),
                unhex(expected),
                "msg len {}",
                msg.len() / 2
            );
        }
        assert!(aes_cmac(&[0u8; 15], b"x").is_none());
    }

    #[test]
    fn ccm_vectors() {
        // RFC 3610 §8 example 1 (7-byte nonce, 4-byte tag), verified
        // against OpenSSL EVP.
        let sealed = aes_ccm_encrypt_tag(
            &unhex("404142434445464748494a4b4c4d4e4f"),
            &unhex("10111213141516"),
            &unhex("20212223"),
            &unhex("0001020304050607"),
            4,
        )
        .unwrap();
        assert_eq!(sealed, unhex("7162015b4dac255d"));
        // SMB-shaped parameters (11-byte nonce, 16-byte tag, 20-byte
        // AAD like a transform header tail); expected bytes produced
        // by OpenSSL EVP_aes_128_ccm, not by this implementation.
        let key: Vec<u8> = (0..16).collect();
        let nonce = unhex("101112131415161718191a");
        let aad: Vec<u8> = (0..20).collect();
        let pt = b"hello smb3 encryption world!!";
        let sealed = aes_ccm_encrypt(&key, &nonce, pt, &aad).unwrap();
        assert_eq!(
            sealed,
            unhex(
                "240a11b7af9d22c6ec3fc9064c00ecd7511cb13621fd0d80982ce222bc\
                 1c27e19be8558ec87b98a3498f4eea36"
            )
        );
        assert_eq!(aes_ccm_decrypt(&key, &nonce, &sealed, &aad).unwrap(), pt);
        // Tampered ciphertext, tag, and AAD all fail; empty plaintext
        // and empty AAD round-trip.
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(aes_ccm_decrypt(&key, &nonce, &bad, &aad).is_none());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(aes_ccm_decrypt(&key, &nonce, &bad, &aad).is_none());
        assert!(aes_ccm_decrypt(&key, &nonce, &sealed, b"wrong aad").is_none());
        let sealed = aes_ccm_encrypt(&key, &nonce, b"", b"").unwrap();
        assert_eq!(sealed.len(), 16);
        assert_eq!(aes_ccm_decrypt(&key, &nonce, &sealed, b"").unwrap(), b"");
        // Bad lengths.
        assert!(aes_ccm_encrypt(&[0u8; 15], &nonce, b"x", b"").is_none());
        assert!(aes_ccm_encrypt(&key, &[0u8; 6], b"x", b"").is_none());
        assert!(aes_ccm_encrypt(&key, &[0u8; 14], b"x", b"").is_none());
        assert!(aes_ccm_decrypt(&key, &nonce, &[0u8; 15], b"").is_none());
    }
}
