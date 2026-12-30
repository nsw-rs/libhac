// SPDX-FileCopyrightText: 2024 mRg
// SPDX-FileCopyrightText: 2018-2022 Alex Barney
// SPDX-FileCopyrightText: 2026 Timothy Redaelli <timothy.redaelli@gmail.com>
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AES-128 modes and RSA signature checks used by the Switch formats.

use aes::Aes128;
use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use rsa::{BoxedUint, Pss, PublicKey};
use sha2::{Digest, Sha256};

fn aes(key: &[u8; 16]) -> Aes128 {
    Aes128::new(&(*key).into())
}

/// AES-128-ECB decryption in place. A trailing partial block is left as is.
pub fn aes_ecb_decrypt(key: &[u8; 16], data: &mut [u8]) {
    let c = aes(key);
    for chunk in data.as_chunks_mut::<16>().0 {
        let mut b = Block::<Aes128>::from(*chunk);
        c.decrypt_block(&mut b);
        chunk.copy_from_slice(&b);
    }
}

/// AES-XTS decryption with Nintendo's big-endian sector number tweak.
///
/// # Panics
/// When `sector_size` is 0.
pub fn aes_xts_decrypt(key: &[u8; 32], data: &mut [u8], sector_size: usize, first_sector: u128) {
    assert!(sector_size > 0, "AES-XTS sector size is 0");
    let (halves, _) = key.as_chunks::<16>();
    let data_cipher = aes(&halves[0]);
    let tweak_cipher = aes(&halves[1]);
    for (i, sector) in data.chunks_mut(sector_size).enumerate() {
        let mut t = Block::<Aes128>::from((first_sector + i as u128).to_be_bytes());
        tweak_cipher.encrypt_block(&mut t);
        let mut tweak: [u8; 16] = t.into();
        for chunk in sector.as_chunks_mut::<16>().0 {
            let mut blk = Block::<Aes128>::from(std::array::from_fn(|k| chunk[k] ^ tweak[k]));
            data_cipher.decrypt_block(&mut blk);
            for k in 0..16 {
                chunk[k] = blk[k] ^ tweak[k];
            }
            // Multiply the tweak by x in GF(2^128), little-endian convention.
            let carry = tweak[15] >> 7;
            for k in (1..16).rev() {
                tweak[k] = (tweak[k] << 1) | (tweak[k - 1] >> 7);
            }
            tweak[0] = (tweak[0] << 1) ^ (carry * 0x87);
        }
    }
}

/// The inverse of [`aes_xts_decrypt`], to build test headers.
#[cfg(test)]
pub(crate) fn aes_xts_encrypt(
    key: &[u8; 32],
    data: &mut [u8],
    sector_size: usize,
    first_sector: u128,
) {
    let (halves, _) = key.as_chunks::<16>();
    let data_cipher = aes(&halves[0]);
    let tweak_cipher = aes(&halves[1]);
    for (i, sector) in data.chunks_mut(sector_size).enumerate() {
        let mut t = Block::<Aes128>::from((first_sector + i as u128).to_be_bytes());
        tweak_cipher.encrypt_block(&mut t);
        let mut tweak = u128::from_le_bytes(t.into());
        for chunk in sector.as_chunks_mut::<16>().0 {
            let x = tweak.to_le_bytes();
            let mut blk = Block::<Aes128>::from(std::array::from_fn(|k| chunk[k] ^ x[k]));
            data_cipher.encrypt_block(&mut blk);
            for k in 0..16 {
                chunk[k] = blk[k] ^ x[k];
            }
            tweak = (tweak << 1) ^ ((tweak >> 127) * 0x87);
        }
    }
}

/// An AES-128-CTR key and the high half of its counter, with the key
/// schedule expanded once.
#[derive(Clone)]
pub struct CtrKey {
    cipher: Aes128,
    upper: [u8; 8],
}

impl std::fmt::Debug for CtrKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CtrKey(..)")
    }
}

impl CtrKey {
    /// Expand `key`; `upper` is the high half of every counter block.
    pub fn new(key: &[u8; 16], upper: [u8; 8]) -> Self {
        CtrKey {
            cipher: aes(key),
            upper,
        }
    }

    /// AES-CTR over `data`, which starts at stream offset `offset`.
    /// The counter is `upper` followed by the big-endian block index. An
    /// unaligned `offset` skips the first `offset % 16` keystream bytes.
    pub fn apply(&self, offset: u64, data: &mut [u8]) {
        // Keystream blocks encrypted per call, so the cipher can use its
        // parallel (pipelined) path.
        const BATCH: usize = 32;
        let mut ks: [Block<Aes128>; BATCH] = std::array::from_fn(|_| Block::<Aes128>::default());
        let mut skip = (offset % 16) as usize;
        let mut data = data;
        let mut counter = offset / 16;
        while !data.is_empty() {
            let blocks = (skip + data.len()).div_ceil(16).min(BATCH);
            for b in &mut ks[..blocks] {
                b[..8].copy_from_slice(&self.upper);
                b[8..].copy_from_slice(&counter.to_be_bytes());
                counter = counter.wrapping_add(1);
            }
            self.cipher.encrypt_blocks(&mut ks[..blocks]);
            let n = data.len().min(blocks * 16 - skip);
            let (chunk, rest) = data.split_at_mut(n);
            let stream = ks[..blocks].iter().flat_map(|b| b.iter()).skip(skip);
            for (d, k) in chunk.iter_mut().zip(stream) {
                *d ^= k;
            }
            data = rest;
            skip = 0;
        }
    }
}

/// RSA-PSS SHA256 verification with public exponent 65537.
pub fn verify_rsa_pss(modulus: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = PublicKey::new(
        BoxedUint::from_be_slice_vartime(modulus),
        BoxedUint::from(65537u32),
    ) else {
        return false;
    };
    let hash = Sha256::digest(message);
    key.verify(Pss::<Sha256>::new(), &hash, signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::RSA_N;

    /// FIPS-197 appendix C.1.
    #[test]
    fn ecb_known_answer() {
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let mut b = hex::decode("69c4e0d86a7b0430d8cdb78070b4c55a").unwrap();
        // A trailing partial block is left as it is.
        b.extend([1, 2, 3]);
        aes_ecb_decrypt(&key, &mut b);
        assert_eq!(hex::encode(b), "00112233445566778899aabbccddeeff010203");
    }

    /// Sectors 5 and 6 of 0x20 bytes each, encrypted by another
    /// implementation with the big-endian sector number as the tweak.
    #[test]
    fn xts_known_answer() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let plain: Vec<u8> = (0..0x40).collect();
        let sealed = hex::decode(
            "bb6282966bcde70df1f603e50a5a4ebaab1089a06d675e03263b36783d572c72360f6c4eb8291d7861c0d71104afa8ec9118816f8ff66dd92da7797d0976fae4",
        )
        .unwrap();
        let mut b = sealed.clone();
        aes_xts_decrypt(&key, &mut b, 0x20, 5);
        assert_eq!(b, plain);
        aes_xts_encrypt(&key, &mut b, 0x20, 5);
        assert_eq!(b, sealed);
    }

    /// A signature made by another implementation: SHA256, MGF1 with
    /// SHA256, 32 bytes of salt.
    #[test]
    fn pss_known_answer() {
        let n = hex::decode(RSA_N).unwrap();
        let msg: Vec<u8> = (0..0x200u32).map(|i| (i * 3) as u8).collect();
        let mut sig = hex::decode("414ad6399dbe72b8594191cd129d7e0dd421449069ba18625cd29378dca03e2b5d95f1415add347de8ced3f2b7dec621788986f09170b0027eaec07c994051a732f6668e620cacecf61bd53da6fdf55404568622cd396c7db055e21bc98d6ab0bff5a587100317b82241026e1861c7229911a528aa4ede314aa7dd0f223256ee8e92516bb055d8a753e592eb99d6ae3d2dcb59f13fdecfd8971c1130905cf5d9d5e5fecd8f98f109ed147485b9b70b3d8ff1968f7979753da6364d9b72097b781123e93e43852c2eb57ef65c04e1254ee649f4f3b89f2b3081e3c13bd33f5641b0ed16143dd084b94f7c7715f72416f03eb754a4d2610bc90bec13a27b8f56da").unwrap();
        assert!(verify_rsa_pss(&n, &msg, &sig));
        assert!(!verify_rsa_pss(&n, &msg[1..], &sig));
        assert!(!verify_rsa_pss(&n[1..], &msg, &sig));
        assert!(!verify_rsa_pss(&[], &msg, &sig));
        sig[0x80] ^= 1;
        assert!(!verify_rsa_pss(&n, &msg, &sig));
    }

    #[test]
    fn ctr_is_an_involution_at_any_aligned_offset() {
        let key = [7u8; 16];
        let upper = [1u8; 8];
        let plain: Vec<u8> = (0..64).collect();
        let mut whole = plain.clone();
        CtrKey::new(&key, upper).apply(0x100, &mut whole);
        // Decrypting the second half alone must use the right counter.
        let mut half = whole[32..].to_vec();
        CtrKey::new(&key, upper).apply(0x120, &mut half);
        assert_eq!(half, plain[32..]);
        // So must an unaligned start.
        let mut odd = whole[13..50].to_vec();
        CtrKey::new(&key, upper).apply(0x10d, &mut odd);
        assert_eq!(odd, plain[13..50]);
    }

    #[test]
    fn ctr_batches_match_single_blocks() {
        let key = [3u8; 16];
        let upper = [9u8; 8];
        // Unaligned and longer than one keystream batch.
        let mut whole = vec![0u8; 0x1234];
        CtrKey::new(&key, upper).apply(0x75, &mut whole);
        for (i, chunk) in whole.chunks(7).enumerate() {
            let mut part = vec![0u8; chunk.len()];
            CtrKey::new(&key, upper).apply(0x75 + i as u64 * 7, &mut part);
            assert_eq!(part, chunk);
        }
    }
}
