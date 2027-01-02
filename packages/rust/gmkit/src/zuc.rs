//! ZUC-128, 128-EEA3 and 128-EIA3. A raw stream cipher does not authenticate data.
//! Never repeat a key/IV or EEA3 counter, bearer and direction under the same key.
use crate::{Error, Result};
use ::zuc::{
    eea3::{Eea3Keystream, eea3_xor_inplace},
    eia3::Eia3Mac,
    zuc128::{Zuc128Keystream, zuc128_xor_inplace},
};
use subtle::ConstantTimeEq;

/// ZUC-128 key size in bytes (128 bits).
pub const KEY_SIZE: usize = 16;
/// ZUC-128 initialization vector size in bytes (128 bits).
pub const IV_SIZE: usize = 16;
/// One-shot allocation limit. Do not split messages by reinitializing the same IV.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;

fn key128(key: &[u8]) -> Result<&[u8; KEY_SIZE]> {
    key.try_into().map_err(|_| Error::InvalidKey)
}

fn iv128(iv: &[u8]) -> Result<&[u8; IV_SIZE]> {
    iv.try_into().map_err(|_| Error::InvalidIv)
}

fn check_length(len: usize) -> Result<()> {
    if len > MAX_BYTES {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// Generate `length` bytes of ZUC-128 keystream from a 16-byte `key` and 16-byte `iv`.
pub fn keystream(key: &[u8], iv: &[u8], length: usize) -> Result<Vec<u8>> {
    check_length(length)?;
    let mut stream = Zuc128Keystream::new(key128(key)?, iv128(iv)?);
    let mut out = vec![0; length];
    for chunk in out.chunks_mut(4) {
        let word = stream.generate().to_be_bytes();
        chunk.copy_from_slice(word.get(..chunk.len()).ok_or(Error::InvalidLength)?);
    }
    Ok(out)
}

/// Generate `words` 32-bit ZUC-128 keystream words from a 16-byte `key` and 16-byte `iv`.
pub fn keystream_words(key: &[u8], iv: &[u8], words: usize) -> Result<Vec<u32>> {
    check_length(words.checked_mul(4).ok_or(Error::InvalidLength)?)?;
    let mut stream = Zuc128Keystream::new(key128(key)?, iv128(iv)?);
    Ok((0..words).map(|_| stream.generate()).collect())
}

/// Encrypt `data` by XORing with the ZUC-128 keystream derived from `key` and `iv`.
pub fn encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    check_length(data.len())?;
    let (key, iv) = (key128(key)?, iv128(iv)?);
    let mut out = data.to_vec();
    zuc128_xor_inplace(key, iv, &mut out, data.len() * 8);
    Ok(out)
}

/// Decrypt `data` by XORing with the ZUC-128 keystream derived from `key` and `iv`.
pub fn decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    encrypt(key, iv, data)
}

/// 3GPP parameters. COUNT is an unsigned 32-bit word, BEARER is 5 bits.
#[derive(Clone, Copy, Debug)]
pub struct Radio {
    count: u32,
    bearer: u8,
    direction: u8,
}

impl Radio {
    /// Construct validated 3GPP radio parameters (`bearer <= 31`, `direction <= 1`).
    pub fn new(count: u32, bearer: u8, direction: u8) -> Result<Self> {
        if bearer > 31 || direction > 1 {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            count,
            bearer,
            direction,
        })
    }

    /// Word-aligned EEA3 keystream, matching Java ZUC.eea3.
    pub fn eea3(self, key: &[u8], bits: usize) -> Result<Vec<u8>> {
        let words = bits.div_ceil(32);
        check_length(words.checked_mul(4).ok_or(Error::InvalidLength)?)?;
        let mut stream = Eea3Keystream::new(self.count, self.bearer, self.direction, key128(key)?);
        let mut out = Vec::with_capacity(words * 4);
        for _ in 0..words {
            out.extend_from_slice(&stream.generate().to_be_bytes());
        }
        Ok(out)
    }

    /// XOR the requested number of high bits and clear unused trailing bits.
    pub fn eea3_encrypt(self, key: &[u8], data: &[u8], bits: usize) -> Result<Vec<u8>> {
        let key = key128(key)?;
        let mut out = prefix(data, bits)?.to_vec();
        eea3_xor_inplace(self.count, self.bearer, self.direction, key, &mut out, bits);
        Ok(out)
    }

    /// Compute the 4-byte 3GPP 128-EIA3 integrity tag over the leading `bits` of `data`.
    pub fn eia3(self, key: &[u8], data: &[u8], bits: usize) -> Result<[u8; 4]> {
        Ok(Eia3Mac::compute(
            self.count,
            self.bearer,
            self.direction,
            key128(key)?,
            prefix(data, bits)?,
            bits,
        )
        .to_be_bytes())
    }

    /// Constant-time verification of a 4-byte 3GPP 128-EIA3 integrity `tag`.
    pub fn verify_eia3(self, key: &[u8], data: &[u8], bits: usize, tag: &[u8]) -> Result<bool> {
        Ok(bool::from(
            self.eia3(key, data, bits)?.as_slice().ct_eq(tag),
        ))
    }
}

fn prefix(data: &[u8], bits: usize) -> Result<&[u8]> {
    let len = bits.div_ceil(8);
    check_length(len)?;
    data.get(..len).ok_or(Error::InvalidLength)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn radio_boundaries() -> Result<()> {
        let key = [0; 16];
        let r = Radio::new(u32::MAX, 31, 1)?;
        assert!(Radio::new(0, 32, 0).is_err());
        assert!(Radio::new(0, 0, 2).is_err());
        assert!(keystream(&key, &key, usize::MAX).is_err());
        assert!(keystream_words(&key, &key, usize::MAX).is_err());
        assert!(encrypt(&key, &[], &[]).is_err());
        assert!(r.eea3(&[], 1).is_err());
        assert!(r.eea3(&key, usize::MAX).is_err());
        assert!(r.eia3(&key, &[], 1).is_err());
        assert!(r.eea3_encrypt(&key, &[0], 9).is_err());
        assert_eq!(r.eea3_encrypt(&key, &[0], 0)?, b"");
        let ct = r.eea3_encrypt(&key, &[255; 2], 9)?;
        assert_eq!(r.eea3_encrypt(&key, &ct, 9)?, [255, 128]);
        assert_eq!(r.eea3(&key, 9)?.len(), 4);
        let tag = r.eia3(&key, &[128], 1)?;
        assert!(r.verify_eia3(&key, &[255], 1, &tag)?);
        assert!(!r.verify_eia3(&key, &[0], 1, &tag)?);
        assert!(!r.verify_eia3(&key, &[128], 1, &[])?);
        assert_eq!(keystream_words(&key, &key, 2)?, [0x27bede74, 0x018082da]);
        Ok(())
    }
}
