//! SM3 streaming digests, HMAC, and three explicitly distinguished KDFs.
use crate::{Error, Result};
use ::sm3::{Digest, Sm3};
use hmac::{Hmac, KeyInit, Mac};
use zeroize::{Zeroize, Zeroizing};

pub const DIGEST_SIZE: usize = 32;
/// Upper bound for each single allocation by the counter KDF or PBKDF2.
pub const MAX_KDF_BYTES: usize = 16 * 1024 * 1024;

/// Streaming hash state. Finalization consumes the state.
#[derive(Default, Clone)]
pub struct Hasher(Sm3);

impl Hasher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.0.update(data);
        self
    }

    pub fn finalize(self) -> [u8; DIGEST_SIZE] {
        self.0.finalize().into()
    }
}

pub fn digest(data: &[u8]) -> [u8; DIGEST_SIZE] {
    Sm3::digest(data).into()
}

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

/// RFC 5869 HKDF-SM3. Length is measured in bytes, up to 255 hash blocks.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = output(length, 255 * DIGEST_SIZE)?;
    hkdf::Hkdf::<Sm3>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .map_err(|_| Error::InvalidLength)?;
    Ok(out)
}

/// PBKDF2-HMAC-SM3 over raw password bytes. Validate untrusted iteration
/// counts against your application's resource policy before calling.
pub fn pbkdf2(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if rounds == 0 {
        return Err(Error::InvalidInput);
    }
    let mut out = output(length, MAX_KDF_BYTES)?;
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
            *pbkdf2(b"password", b"salt", 2, 40)?,
            hex!(
                "fee723a2bc966e11dffb66133f4e8df577383c78ade30e3298edbd3e54ed85b7650006f9e15d3798"
            )
        );
        assert_eq!(
            *kdf(&[b"a", b"bc"], 33)?,
            hex!("fe1ea80dac6f100c33537bd24619ec7c72a1e8b1ffeaefb1eb52a37791fdaf619d")
        );
        assert!(kdf(&[], 0).is_err());
        assert!(kdf(&[], usize::MAX).is_err());
        assert!(pbkdf2(b"x", b"salt", 0, 32).is_err());
        assert!(hkdf(b"ikm", b"", b"", 8161).is_err());
        assert_eq!(hkdf(b"ikm", b"", b"", 8160)?.len(), 8160);
        Ok(())
    }
}
