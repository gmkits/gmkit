//! SM3 streaming digests, HMAC, and three explicitly distinguished KDFs.
use crate::{Error, Result};
use ::sm3::{Digest, Sm3};
use hmac::{Hmac, KeyInit, Mac};
use zeroize::{Zeroize, Zeroizing};

/// SM3 output digest length in bytes (256 bits).
pub const DIGEST_SIZE: usize = 32;
/// Maximum number of bytes returned by the SM2/SM9 counter KDF.
pub const MAX_KDF_BYTES: usize = 16 * 1024 * 1024;

/// Streaming hash state. Finalization consumes the state.
#[derive(Default, Clone)]
pub struct Hasher(Sm3);

impl Hasher {
    /// Create a new SM3 streaming hash context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Absorb additional message bytes into the running SM3 state.
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.update(data);
        self
    }

    /// Finish hashing and return the 32-byte SM3 digest.
    pub fn finalize(self) -> [u8; DIGEST_SIZE] {
        self.0.finalize().into()
    }
}

/// Compute the 32-byte SM3 digest of `data` in one shot.
pub fn digest(data: &[u8]) -> [u8; DIGEST_SIZE] {
    Sm3::digest(data).into()
}

/// Compute the 32-byte HMAC-SM3 tag for `data` under `key`.
pub fn hmac(key: &[u8], data: &[u8]) -> Result<[u8; DIGEST_SIZE]> {
    let mut mac = Hmac::<Sm3>::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

/// Accept a complete 32-byte tag only.
pub fn verify_hmac(key: &[u8], data: &[u8], tag: &[u8]) -> Result<bool> {
    let mut mac = Hmac::<Sm3>::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    mac.update(data);
    Ok(mac.verify_slice(tag).is_ok())
}

fn output(length: usize, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !(1..=limit).contains(&length) {
        return Err(Error::InvalidLength);
    }
    Ok(Zeroizing::new(vec![0; length]))
}

/// SM2/SM9 counter KDF: SM3(Z || ct), with ct starting at 1 in big-endian.
/// The caller controls framing. No separators are inserted between parts.
pub fn kdf(parts: &[&[u8]], length: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = output(length, MAX_KDF_BYTES)?;
    let mut prefix = Sm3::new();
    for part in parts {
        prefix.update(part);
    }
    for (i, chunk) in out.chunks_mut(DIGEST_SIZE).enumerate() {
        let ct = u32::try_from(i + 1).map_err(|_| Error::InvalidLength)?;
        let mut block = prefix.clone().chain_update(ct.to_be_bytes()).finalize();
        chunk.copy_from_slice(block.get(..chunk.len()).ok_or(Error::InvalidLength)?);
        block.as_mut_slice().zeroize();
    }
    Ok(out)
}

/// RFC 5869 HKDF-Extract with SM3. Supply an empty salt for the default
/// all-zero salt. The argument order matches Java's `Hkdf.extract(SM3, ikm, salt)`.
pub fn hkdf_extract(ikm: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; DIGEST_SIZE]>> {
    // HMAC pads short keys with zeroes, so an empty key has the same effect
    // as a digest-sized zero key.
    hmac(salt, ikm).map(Zeroizing::new)
}

/// RFC 5869 HKDF-Expand with SM3. The pseudorandom key must contain at
/// least 32 bytes. The requested output length must be in 1..=8160 bytes.
pub fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
    let hkdf = hkdf::Hkdf::<Sm3>::from_prk(prk).map_err(|_| Error::InvalidKey)?;
    let mut out = output(length, 255 * DIGEST_SIZE)?;
    hkdf.expand(info, &mut out)
        .map_err(|_| Error::InvalidLength)?;
    Ok(out)
}

/// RFC 5869 HKDF-SM3. Length is measured in bytes, up to 255 hash blocks.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
    let prk = hkdf_extract(ikm, salt)?;
    hkdf_expand(prk.as_slice(), info, length)
}

/// PBKDF2-HMAC-SM3 over raw password bytes. Matches Java GMKit's limits of
/// at least 8 salt bytes, 1000..=100_000_000 rounds and 1..=1024 output bytes.
/// These are compatibility bounds. Validate untrusted iteration
/// counts against your application's resource policy before calling.
pub fn pbkdf2(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if salt.len() < 8 {
        return Err(Error::InvalidLength);
    }
    if !(1000..=100_000_000).contains(&rounds) {
        return Err(Error::InvalidInput);
    }
    let mut out = output(length, 1024)?;
    pbkdf2::pbkdf2_hmac::<Sm3>(password, salt, rounds, &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn stream_and_empty_input() {
        let mut h = Hasher::new();
        h.update(b"a").update(b"").update(b"b");
        let alternate = h.clone();
        h.update(b"c");
        assert_eq!(
            h.finalize(),
            hex!("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
        );
        assert_eq!(alternate.finalize(), digest(b"ab"));
        assert_eq!(
            digest(b""),
            hex!("1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b")
        );
    }

    #[test]
    fn openssl_vectors_and_limits() -> Result<()> {
        let tag = hex!("28e63256e7c5a087b1f073265dc53092163f7b82729735d06f28f10af9d52393");
        assert_eq!(hmac(b"key", b"abc")?, tag);
        assert!(verify_hmac(b"key", b"abc", &tag)?);
        assert!(!verify_hmac(b"key", b"bad", &tag)?);
        assert!(!verify_hmac(b"key", b"abc", &tag[..31])?);
        assert_eq!(
            *kdf(&[b"a", b"bc"], 33)?,
            hex!("fe1ea80dac6f100c33537bd24619ec7c72a1e8b1ffeaefb1eb52a37791fdaf619d")
        );
        assert!(kdf(&[], 0).is_err());
        assert!(kdf(&[], usize::MAX).is_err());
        Ok(())
    }

    #[test]
    fn hkdf_stages_match_openssl_and_java_limits() -> Result<()> {
        let prk = hkdf_extract(b"ikm", b"salt")?;
        assert_eq!(
            *prk,
            hex!("991feb8d4e9a414a2c8108e12c1a61bb43a79d49e94f1917bf6249c51a62a757")
        );
        let okm = hkdf_expand(prk.as_slice(), b"info", 42)?;
        assert_eq!(
            *okm,
            hex!(
                "315a3171a989f11d4b10d39d48360982fc7f586ccbc688699af779c6e05a33558f3594a46e728a8bf6d4"
            )
        );
        assert_eq!(hkdf(b"ikm", b"salt", b"info", 42)?, okm);
        assert_eq!(hkdf_extract(b"", b"")?, hkdf_extract(b"", &[0; 32])?);
        assert_eq!(hkdf_expand(&[0; 31], b"", 1), Err(Error::InvalidKey));
        assert_eq!(hkdf_expand(&[0; 33], b"", 1)?.len(), 1);
        for length in [0, 8161, usize::MAX] {
            assert_eq!(hkdf(b"ikm", b"", b"", length), Err(Error::InvalidLength));
            assert_eq!(hkdf_expand(&*prk, b"", length), Err(Error::InvalidLength));
        }
        assert_eq!(hkdf(b"ikm", b"", b"", 8160)?.len(), 8160);
        Ok(())
    }

    #[test]
    fn pbkdf2_matches_openssl_and_java_limits() -> Result<()> {
        let salt = b"salt1234";
        let key = pbkdf2(b"password", salt, 1000, 40)?;
        assert_eq!(
            *key,
            hex!(
                "1f7f48a74828642b77cc9158ee387dba9c3b4f291dbe112483233855f29b46e75dd9522f6439a410"
            )
        );
        assert_eq!(*pbkdf2(b"password", salt, 1000, 1)?, key[..1]);
        assert_eq!(pbkdf2(b"", salt, 1000, 1024)?.len(), 1024);
        assert_eq!(
            pbkdf2(b"x", &salt[..7], 1000, 32),
            Err(Error::InvalidLength)
        );
        for rounds in [0, 999, 100_000_001, u32::MAX] {
            assert_eq!(pbkdf2(b"x", salt, rounds, 32), Err(Error::InvalidInput));
        }
        for length in [0, 1025, usize::MAX] {
            assert_eq!(pbkdf2(b"x", salt, 1000, length), Err(Error::InvalidLength));
        }
        Ok(())
    }
}
