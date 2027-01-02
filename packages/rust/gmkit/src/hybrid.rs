//! SM2-wrapped one-time SM4 key and an authenticated payload, interoperable
//! with Java SM2Sm4Hybrid. The fields do not specify a serialization format.
//! AAD comes from the receiving application, never from untrusted metadata.
use crate::{
    Error, Result,
    sm2::{CipherMode, PrivateKey, PublicKey},
    sm4::{self, Mode, Options},
};
use zeroize::Zeroizing;

/// Transport these fields separately. No private key or plaintext is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// One-time 16-byte SM4 session key encrypted under the recipient's SM2 public key (`C1C3C2`).
    pub encrypted_key: Vec<u8>,
    /// SM4 AEAD encrypted payload bytes (without trailing tag).
    pub ciphertext: Vec<u8>,
    /// Nonce / IV used for SM4-GCM or SM4-CCM encryption.
    pub nonce: Vec<u8>,
    /// Authentication tag produced by SM4-GCM or SM4-CCM.
    pub tag: Vec<u8>,
    /// Authenticated symmetric cipher mode (`Mode::Gcm` or `Mode::Ccm`).
    pub mode: Mode,
}

/// Use a fresh SM4 key, random 12-byte nonce, SM4-GCM and 16-byte tag.
pub fn seal(public: &PublicKey, plaintext: &[u8], aad: &[u8]) -> Result<Envelope> {
    seal_with(public, plaintext, Options::gcm(&[], aad))
}

fn check_profile(mode: Mode, tag_len: usize) -> Result<()> {
    match mode {
        Mode::Gcm if tag_len == 16 => Ok(()),
        Mode::Ccm if (4..=16).contains(&tag_len) && tag_len.is_multiple_of(2) => Ok(()),
        Mode::Gcm | Mode::Ccm => Err(Error::InvalidTag),
        _ => Err(Error::InvalidInput),
    }
}

/// Only GCM and CCM are accepted. Empty IV requests a random 12-byte nonce.
pub fn seal_with(public: &PublicKey, plaintext: &[u8], options: Options<'_>) -> Result<Envelope> {
    check_profile(options.mode, options.tag_len.unwrap_or(16))?;
    let random_nonce;
    let mut params = options;
    if params.iv.is_empty() {
        random_nonce = sm4::generate_nonce()?;
        params.iv = &random_nonce;
    }
    let key = sm4::generate_key()?;
    let encrypted_key = public.encrypt(key.as_slice(), CipherMode::C1C3C2)?;
    let encrypted = sm4::encrypt(key.as_slice(), plaintext, params)?;
    Ok(Envelope {
        encrypted_key,
        ciphertext: encrypted.ciphertext,
        nonce: params.iv.to_vec(),
        tag: encrypted.tag.ok_or(Error::InvalidState)?,
        mode: params.mode,
    })
}

/// Reject unauthenticated modes and truncated GCM tags before decrypting.
/// The wrapped key is exactly one 16-byte SM4 key with an uncompressed C1.
pub fn open(private: &PrivateKey, envelope: &Envelope, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    check_profile(envelope.mode, envelope.tag.len())?;
    if envelope.encrypted_key.len() != 65 + 32 + sm4::KEY_SIZE {
        return Err(Error::AuthenticationFailed);
    }
    let key = private
        .decrypt(&envelope.encrypted_key, CipherMode::C1C3C2)
        .map_err(|_| Error::AuthenticationFailed)?;
    let mut options = match envelope.mode {
        Mode::Gcm => Options::gcm(&envelope.nonce, aad),
        Mode::Ccm => Options::ccm(&envelope.nonce, aad),
        _ => return Err(Error::InvalidInput),
    };
    options.tag_len = Some(envelope.tag.len());
    sm4::decrypt(&key, &envelope.ciphertext, Some(&envelope.tag), options)
        .map(Zeroizing::new)
        .map_err(|_| Error::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn java_envelope_profiles_and_rejection() -> Result<()> {
        let key = PrivateKey::generate()?;
        let public = key.public_key();
        let msg = b"message\x00";
        let aad = b"bound context";
        let a = seal(&public, msg, aad)?;
        let b = seal(&public, msg, aad)?;
        assert_ne!(a.encrypted_key, b.encrypted_key);
        assert_ne!(a.nonce, b.nonce);
        assert_eq!(a.tag.len(), 16);
        assert_eq!(a.nonce.len(), 12);
        assert_eq!(*open(&key, &a, aad)?, msg);
        assert!(open(&key, &a, b"").is_err());
        assert!(open(&PrivateKey::generate()?, &a, aad).is_err());
        let mut options = Options::ccm(&[9; 13], aad);
        options.tag_len = Some(8);
        let c = seal_with(&public, msg, options)?;
        assert_eq!(c.tag.len(), 8);
        assert_eq!(*open(&key, &c, aad)?, msg);
        for selector in 0..6 {
            let mut bad = a.clone();
            match selector {
                0 => bad.tag.truncate(12),
                1 => bad.ciphertext[0] ^= 1,
                2 => bad.nonce[0] ^= 1,
                3 => bad.encrypted_key[80] ^= 1,
                4 => bad.mode = Mode::Cbc,
                _ => bad.tag[15] ^= 1,
            }
            assert!(open(&key, &bad, aad).is_err());
        }
        assert!(seal_with(&public, msg, Options::default()).is_err());
        Ok(())
    }
}
