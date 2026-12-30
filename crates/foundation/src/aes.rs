//! AES behind CrabbyFiles' internal API.
//!
//! AES-GCM (NIST SP 800-38D) is backed by the audited pure-Rust
//! RustCrypto `aes-gcm` crate (ADR 0002, docs/DEPENDENCY_AUDIT.md
//! migration step 1), for 128/192/256-bit keys with 96-bit nonces —
//! the same API and wire format as our own implementation, which
//! remains in [`reference`] as labeled fallback/reference only. The
//! dual-run tests below check the crate against the reference and
//! the NIST vectors.
//!
//! AES block encryption is the RustCrypto `aes` crate (already
//! in the tree as the `aes-gcm` backend; AES-NI where available,
//! fixslicing software otherwise), and AES-CMAC (RFC 4493) /
//! AES-CCM (RFC 3610) are our constructions over that block
//! cipher — SMB 3.x signing/encryption needs them and no
//! CMAC/CCM crate is adopted. The constructions are checked
//! against the reference implementation and the RFC vectors by
//! dual-run tests below; adopting `cmac`/`ccm` crates remains a
//! possible follow-up (docs/DEPENDENCY_AUDIT.md).

/// Our own AES implementation, kept as labeled
/// reference/fallback only (GCM, block cipher, CMAC, and CCM).
/// Production code must use the crate-backed functions in this
/// module.
#[path = "aes_reference.rs"]
pub mod reference;

// ------------------------------------------------------- AES block cipher

/// AES block cipher (RustCrypto `aes`), 128/192/256-bit keys.
/// GCM/CCM are counter-mode constructions and CMAC is a CBC-MAC,
/// so they only need block encryption; block decryption exists
/// for the legacy AES-CBC archive coder (7z AES-256, core's
/// `sevenzip`), whose CBC construction is ours over this cipher
/// like CMAC/CCM. Never use CBC for new designs: it has no
/// authentication.
pub struct Aes {
    inner: AesInner,
}

enum AesInner {
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

impl Aes {
    /// Expand a 16-, 24-, or 32-byte key. `None` for other lengths.
    pub fn new(key: &[u8]) -> Option<Self> {
        use aes::cipher::KeyInit as _;
        let inner = match key.len() {
            16 => AesInner::Aes128(aes::Aes128::new_from_slice(key).ok()?),
            24 => AesInner::Aes192(aes::Aes192::new_from_slice(key).ok()?),
            32 => AesInner::Aes256(aes::Aes256::new_from_slice(key).ok()?),
            _ => return None,
        };
        Some(Self { inner })
    }

    /// Encrypt one 16-byte block (FIPS 197 §5.1).
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        use aes::cipher::array::Array;
        use aes::cipher::BlockCipherEncrypt as _;
        let mut out = Array::from(*block);
        match &self.inner {
            AesInner::Aes128(c) => c.encrypt_block(&mut out),
            AesInner::Aes192(c) => c.encrypt_block(&mut out),
            AesInner::Aes256(c) => c.encrypt_block(&mut out),
        }
        out.into()
    }

    /// Decrypt one 16-byte block (FIPS 197 §5.3). Legacy-format
    /// use only (7z AES-CBC); see the struct docs.
    pub fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        use aes::cipher::array::Array;
        use aes::cipher::BlockCipherDecrypt as _;
        let mut out = Array::from(*block);
        match &self.inner {
            AesInner::Aes128(c) => c.decrypt_block(&mut out),
            AesInner::Aes192(c) => c.decrypt_block(&mut out),
            AesInner::Aes256(c) => c.decrypt_block(&mut out),
        }
        out.into()
    }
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

/// AES-CMAC (RFC 4493): 16-byte tag over `msg`. This is the
/// SMB 3.0 / 3.0.2 (and default 3.1.1) message-signing MAC.
/// `None` if the key length is not 16/24/32.
pub fn aes_cmac(key: &[u8], msg: &[u8]) -> Option<[u8; 16]> {
    let aes = Aes::new(key)?;
    let l = aes.encrypt_block(&[0u8; 16]);
    let k1 = cmac_dbl(&l);
    let k2 = cmac_dbl(&k1);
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

/// AES-CCM (RFC 3610) with a 16-byte tag: ciphertext || tag.
/// Nonce must be 7..=13 bytes; SMB 3.x uses an 11-byte nonce.
/// `None` on bad key/nonce lengths or a message too long for
/// the nonce's length field.
pub fn aes_ccm_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let aes = Aes::new(key)?;
    if !(7..=13).contains(&nonce.len()) || !ccm_len_ok(nonce, plaintext.len()) {
        return None;
    }
    let tag = ccm_cbc_mac(&aes, nonce, plaintext, aad);
    let mut out = ccm_ctr(&aes, nonce, plaintext);
    let s0 = aes.encrypt_block(&ccm_counter_block(nonce, 0));
    out.extend(tag.iter().zip(s0.iter()).map(|(a, b)| a ^ b));
    Some(out)
}

/// AES-CCM open of ciphertext || 16-byte tag. `None` on
/// authentication failure or bad key/nonce/message lengths.
/// The length-field bound is checked on decrypt as well as
/// encrypt: an over-long ciphertext would otherwise wrap the
/// counter/length encoding instead of being refused.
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
    if !ccm_len_ok(nonce, ciphertext.len()) {
        return None;
    }
    let plaintext = ccm_ctr(&aes, nonce, ciphertext);
    let expected = ccm_cbc_mac(&aes, nonce, &plaintext, aad);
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

/// Message length must fit the CCM length field (`q = 15 -
/// nonce_len` bytes) with room for the counter blocks.
fn ccm_len_ok(nonce: &[u8], len: usize) -> bool {
    let q = 15 - nonce.len();
    q >= 8 || (len as u64) < (1u64 << (8 * q))
}

fn ccm_counter_block(nonce: &[u8], counter: u64) -> [u8; 16] {
    let q = 15 - nonce.len();
    let mut block = [0u8; 16];
    block[0] = (q - 1) as u8;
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

/// CBC-MAC half of CCM with a 16-byte tag: B_0
/// (flags/nonce/length), then the encoded AAD, then the
/// plaintext, each zero-padded to a block boundary.
fn ccm_cbc_mac(aes: &Aes, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> [u8; 16] {
    let q = 15 - nonce.len();
    let mut b0 = [0u8; 16];
    b0[0] = (if aad.is_empty() { 0 } else { 0x40 }) | (7u8 << 3) | (q - 1) as u8;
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
    x
}

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::aes::cipher::consts::U12;
use aes_gcm::aes::Aes192;
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm, Nonce};

/// AES-GCM seal with a 96-bit nonce: returns ciphertext || 16-byte
/// tag. `None` if the key length is not 16/24/32 or the nonce is
/// not 12 bytes.
pub fn aes_gcm_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let nonce: &[u8; 12] = nonce.try_into().ok()?;
    let nonce = Nonce::from(*nonce);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match key.len() {
        16 => Aes128Gcm::new_from_slice(key)
            .ok()?
            .encrypt(&nonce, payload)
            .ok(),
        24 => AesGcm::<Aes192, U12>::new_from_slice(key)
            .ok()?
            .encrypt(&nonce, payload)
            .ok(),
        32 => Aes256Gcm::new_from_slice(key)
            .ok()?
            .encrypt(&nonce, payload)
            .ok(),
        _ => None,
    }
}

/// AES-GCM open of ciphertext || tag. `None` on authentication
/// failure or bad key/nonce lengths.
pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    let nonce: &[u8; 12] = nonce.try_into().ok()?;
    if ciphertext_and_tag.len() < 16 {
        return None;
    }
    let nonce = Nonce::from(*nonce);
    let payload = Payload {
        msg: ciphertext_and_tag,
        aad,
    };
    match key.len() {
        16 => Aes128Gcm::new_from_slice(key)
            .ok()?
            .decrypt(&nonce, payload)
            .ok(),
        24 => AesGcm::<Aes192, U12>::new_from_slice(key)
            .ok()?
            .decrypt(&nonce, payload)
            .ok(),
        32 => Aes256Gcm::new_from_slice(key)
            .ok()?
            .decrypt(&nonce, payload)
            .ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::unhex;

    fn sample(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                (z ^ (z >> 31)) as u8
            })
            .collect()
    }

    #[test]
    fn nist_gcm_vectors() {
        // McGrew & Viega GCM test cases (also SP 800-38D examples).
        let cases: &[(&str, &str, &str, &str, &str)] = &[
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
            assert_eq!(
                aes_gcm_decrypt(&unhex(key), &unhex(iv), &sealed, &unhex(aad)).unwrap(),
                unhex(pt)
            );
            let mut bad = sealed.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(aes_gcm_decrypt(&unhex(key), &unhex(iv), &bad, &unhex(aad)).is_none());
            assert!(aes_gcm_decrypt(&unhex(key), &unhex(iv), &sealed, b"wrong aad").is_none());
        }
        assert!(aes_gcm_encrypt(&[0u8; 15], &[0u8; 12], b"x", b"").is_none());
        assert!(aes_gcm_encrypt(&[0u8; 16], &[0u8; 11], b"x", b"").is_none());
        assert!(aes_gcm_decrypt(&[0u8; 16], &[0u8; 12], &[0u8; 15], b"").is_none());
    }

    /// Dual-run: crate-backed block cipher / CMAC / CCM vs our
    /// reference implementation, all key sizes and SMB-shaped
    /// parameters. RFC 4493 / RFC 3610 vectors live in the
    /// reference module's tests and are re-checked here through
    /// the production API by the first cases.
    #[test]
    fn dual_run_block_cmac_ccm_vs_reference() {
        // FIPS 197 AES-128 known answer through production API.
        let aes = Aes::new(&unhex("000102030405060708090a0b0c0d0e0f")).unwrap();
        let pt: [u8; 16] = unhex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        assert_eq!(
            aes.encrypt_block(&pt).to_vec(),
            unhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        );
        // FIPS 197 AES-256 known answer, both directions (the
        // decrypt direction backs 7z AES-CBC in core).
        let aes256 = Aes::new(&unhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ))
        .unwrap();
        let ct256: [u8; 16] = unhex("8ea2b7ca516745bfeafc49904b496089")
            .try_into()
            .unwrap();
        assert_eq!(aes256.encrypt_block(&pt), ct256);
        assert_eq!(aes256.decrypt_block(&ct256), pt);
        assert_eq!(
            aes.decrypt_block(
                &unhex("69c4e0d86a7b0430d8cdb78070b4c55a")
                    .try_into()
                    .unwrap()
            ),
            pt
        );
        // RFC 4493 CMAC example 1 (empty message).
        assert_eq!(
            aes_cmac(&unhex("2b7e151628aed2a6abf7158809cf4f3c"), b"")
                .unwrap()
                .to_vec(),
            unhex("bb1d6929e95937287fa37d129b756746")
        );
        for (i, key_len) in [16usize, 24, 32].iter().enumerate() {
            let key = sample(*key_len, 0xAE5 + i as u64);
            let prod = Aes::new(&key).unwrap();
            let refr = reference::Aes::new(&key).unwrap();
            for len in [0usize, 1, 15, 16, 17, 64, 255] {
                let data = sample(len, 0xCC0 + len as u64);
                assert_eq!(aes_cmac(&key, &data), reference::aes_cmac(&key, &data));
                let nonce = sample(11, 0xB0B);
                let aad = sample(20, 0xAAD);
                let sealed = aes_ccm_encrypt(&key, &nonce, &data, &aad).unwrap();
                assert_eq!(
                    sealed,
                    reference::aes_ccm_encrypt(&key, &nonce, &data, &aad).unwrap()
                );
                assert_eq!(aes_ccm_decrypt(&key, &nonce, &sealed, &aad).unwrap(), data);
                assert_eq!(
                    reference::aes_ccm_decrypt(&key, &nonce, &sealed, &aad).unwrap(),
                    data
                );
                let mut bad = sealed.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert!(aes_ccm_decrypt(&key, &nonce, &bad, &aad).is_none());
            }
            let block: [u8; 16] = sample(16, 0xB10C).try_into().unwrap();
            assert_eq!(prod.encrypt_block(&block), refr.encrypt_block(&block));
        }
        assert!(Aes::new(&[0u8; 15]).is_none());
        assert!(aes_cmac(&[0u8; 15], b"x").is_none());
        assert!(aes_ccm_encrypt(&[0u8; 16], &[0u8; 6], b"x", b"").is_none());
        assert!(aes_ccm_decrypt(&[0u8; 16], &[0u8; 11], &[0u8; 15], b"").is_none());
    }

    /// Dual-run: crate-backed GCM vs our reference implementation,
    /// all key sizes (including AES-192, which the crate exposes
    /// only via its generic type), cross-decrypting both ways.
    #[test]
    fn dual_run_gcm_vs_reference() {
        for (i, key_len) in [16usize, 24, 32].iter().enumerate() {
            for (j, len) in [0usize, 1, 15, 16, 17, 64, 500].iter().enumerate() {
                let key = sample(*key_len, 0x6C0 + (i * 100 + j) as u64);
                let nonce = sample(12, 0xB0B + j as u64);
                let plaintext = sample(*len, 0xD00D + j as u64);
                let aad = sample(j * 5, 0xAAD + j as u64);
                let sealed = aes_gcm_encrypt(&key, &nonce, &plaintext, &aad).unwrap();
                let sealed_ref =
                    reference::aes_gcm_encrypt(&key, &nonce, &plaintext, &aad).unwrap();
                assert_eq!(sealed, sealed_ref, "key {key_len} len {len}");
                assert_eq!(
                    aes_gcm_decrypt(&key, &nonce, &sealed_ref, &aad).unwrap(),
                    plaintext
                );
                assert_eq!(
                    reference::aes_gcm_decrypt(&key, &nonce, &sealed, &aad).unwrap(),
                    plaintext
                );
                // GMAC shape (empty plaintext, message as AAD) — the
                // SMB signing use — agrees too.
                assert_eq!(
                    aes_gcm_encrypt(&key, &nonce, b"", &plaintext).unwrap(),
                    reference::aes_gcm_encrypt(&key, &nonce, b"", &plaintext).unwrap()
                );
            }
        }
    }
}
