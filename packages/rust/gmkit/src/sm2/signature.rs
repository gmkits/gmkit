use super::{DEFAULT_USER_ID, PrivateKey, PublicKey, RandomSource};
use crate::{Error, Result};
use ::sm2::{
    Sm2,
    dsa::{
        Signature, SigningKey, VerifyingKey,
        signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner},
    },
    elliptic_curve::sec1::ToSec1Point,
};
use ::sm3::{Digest, Sm3};
use primeorder::PrimeCurveParams;

/// Specify the encoding explicitly. A DER signature can also be 64 bytes long.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SignatureFormat {
    /// Fixed-width, unsigned r || s.
    #[default]
    Raw,
    /// Canonical ASN.1 SEQUENCE of two positive INTEGERs.
    Der,
}

impl SignatureFormat {
    fn parse(self, input: &[u8]) -> Result<Signature> {
        match self {
            Self::Raw => Signature::from_slice(input),
            Self::Der if (8..=72).contains(&input.len()) => Signature::from_der(input),
            Self::Der => return Err(Error::InvalidSignature),
        }
        .map_err(|_| Error::InvalidSignature)
    }
}

/// Convert a validated 64-byte r || s signature to DER.
pub fn signature_to_der(raw: &[u8]) -> Result<Vec<u8>> {
    Ok(SignatureFormat::Raw.parse(raw)?.to_der().to_vec())
}

/// Convert a canonical DER signature to 64-byte r || s.
pub fn signature_from_der(der: &[u8]) -> Result<[u8; 64]> {
    Ok(SignatureFormat::Der.parse(der)?.to_bytes().into())
}

/// SM3(message) for protocols explicitly omitting the user identity binding.
pub fn compute_e_without_z(message: &[u8]) -> [u8; 32] {
    Sm3::digest(message).into()
}

impl PublicKey {
    /// Compute ZA from a binary identity, exactly as encoded on the wire.
    /// Empty IDs select the Java default. The 16-bit bit count limits IDs to 8191 bytes.
    pub fn compute_z(&self, id: &[u8]) -> Result<[u8; 32]> {
        self.compute_z_exact(if id.is_empty() { DEFAULT_USER_ID } else { id })
    }

    /// Use every byte of an explicitly supplied identity, including a zero-length ID.
    pub fn compute_z_exact(&self, id: &[u8]) -> Result<[u8; 32]> {
        let bits = id
            .len()
            .checked_mul(8)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(Error::InvalidIdentity)?;
        let public = self.0.to_sec1_point(false);
        let mut hash = Sm3::new();
        hash.update(bits.to_be_bytes());
        hash.update(id);
        hash.update(Sm2::EQUATION_A.to_bytes());
        hash.update(Sm2::EQUATION_B.to_bytes());
        hash.update(Sm2::GENERATOR.0.to_bytes());
        hash.update(Sm2::GENERATOR.1.to_bytes());
        hash.update(&public.as_bytes()[1..]);
        Ok(hash.finalize().into())
    }

    /// Compute SM3(ZA || message).
    pub fn compute_e(&self, message: &[u8], id: &[u8]) -> Result<[u8; 32]> {
        self.compute_e_exact(message, if id.is_empty() { DEFAULT_USER_ID } else { id })
    }

    /// Compute SM3(ZA || message) without substituting a default identity.
    pub fn compute_e_exact(&self, message: &[u8], id: &[u8]) -> Result<[u8; 32]> {
        Ok(Sm3::new_with_prefix(self.compute_z_exact(id)?)
            .chain_update(message)
            .finalize()
            .into())
    }

    /// Verify an identity-bound signature. Malformed or mismatching signatures
    /// return false, while an unrepresentable ID returns an error.
    pub fn verify(
        &self,
        message: &[u8],
        id: &[u8],
        signature: &[u8],
        format: SignatureFormat,
    ) -> Result<bool> {
        self.verify_digest(&self.compute_e(message, id)?, signature, format)
    }

    /// Verify with an explicit identity, with no empty-ID substitution.
    pub fn verify_exact(
        &self,
        message: &[u8],
        id: &[u8],
        signature: &[u8],
        format: SignatureFormat,
    ) -> Result<bool> {
        self.verify_digest(&self.compute_e_exact(message, id)?, signature, format)
    }

    /// Verify an already computed 32-byte digest. This does not add ZA.
    pub fn verify_digest(
        &self,
        digest: &[u8],
        signature: &[u8],
        format: SignatureFormat,
    ) -> Result<bool> {
        if digest.len() != 32 {
            return Err(Error::InvalidLength);
        }
        let Ok(sig) = format.parse(signature) else {
            return Ok(false);
        };
        let key = VerifyingKey::new("", self.0).map_err(|_| Error::InvalidKey)?;
        Ok(key.verify_prehash(digest, &sig).is_ok())
    }

    /// Verify using SM3(message) only for legacy protocols that omit ZA.
    pub fn verify_without_z(
        &self,
        message: &[u8],
        signature: &[u8],
        format: SignatureFormat,
    ) -> Result<bool> {
        self.verify_digest(&compute_e_without_z(message), signature, format)
    }
}

impl PrivateKey {
    /// Sign using SM3(ZA || message) and fresh randomness.
    pub fn sign(&self, message: &[u8], id: &[u8], format: SignatureFormat) -> Result<Vec<u8>> {
        self.sign_exact(
            message,
            if id.is_empty() { DEFAULT_USER_ID } else { id },
            format,
        )
    }

    /// Sign with an explicit identity. An empty slice is a zero-length identity.
    pub fn sign_exact(
        &self,
        message: &[u8],
        id: &[u8],
        format: SignatureFormat,
    ) -> Result<Vec<u8>> {
        let key = self.signing_key()?;
        // RustCrypto already derived this point while constructing the signer.
        let public = PublicKey(key.verifying_key().into());
        sign_prehashed(&key, &public.compute_e_exact(message, id)?, format)
    }

    /// Sign a caller-supplied 32-byte digest. This does not add ZA.
    pub fn sign_digest(&self, digest: &[u8], format: SignatureFormat) -> Result<Vec<u8>> {
        if digest.len() != 32 {
            return Err(Error::InvalidLength);
        }
        sign_prehashed(&self.signing_key()?, digest, format)
    }

    /// Sign SM3(message) only for legacy protocols that omit ZA.
    pub fn sign_without_z(&self, message: &[u8], format: SignatureFormat) -> Result<Vec<u8>> {
        self.sign_digest(&compute_e_without_z(message), format)
    }

    fn signing_key(&self) -> Result<SigningKey> {
        if !self.can_sign() {
            return Err(Error::InvalidKey);
        }
        // RustCrypto's ID API accepts only UTF-8. The prehash API allows the
        // binary ID handled above and does not hash or bind the identity again.
        SigningKey::new("", &self.0).map_err(|_| Error::InvalidKey)
    }
}

fn sign_prehashed(key: &SigningKey, digest: &[u8], format: SignatureFormat) -> Result<Vec<u8>> {
    let mut rng = RandomSource::new();
    for _ in 0..super::MAX_RANDOM_READS {
        match key.sign_prehash_with_rng(&mut rng, digest) {
            Ok(sig) => {
                return Ok(match format {
                    SignatureFormat::Raw => sig.to_vec(),
                    SignatureFormat::Der => sig.to_der().to_vec(),
                });
            }
            Err(_) if rng.0 == 0 => return Err(Error::RandomUnavailable),
            // A rejected nonce needs an independent new draw.
            Err(_) => continue,
        }
    }
    Err(Error::RandomUnavailable)
}
