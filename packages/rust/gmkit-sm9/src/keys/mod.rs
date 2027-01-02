mod pem;

use crate::math::{Fr, G1, G2, Gt, pairing};
use crate::secret::guard;
use crate::{Error, Result};
use sm3::{Digest, Sm3};
use std::sync::{Arc, OnceLock};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) const HID_ENC: u8 = 3;
pub(crate) const HID_SIGN: u8 = 1;

pub(crate) fn scalar(bytes: &[u8]) -> Result<Fr> {
    if bytes.len() != 32 {
        return Err(Error::InvalidKey);
    }
    let x = Fr::from_slice(bytes).ok_or(Error::InvalidKey)?;
    if x.is_zero() || !bool::from(Zeroizing::new(x.to_slice()).ct_eq(bytes)) {
        return Err(Error::InvalidKey);
    }
    Ok(x)
}

pub(crate) fn random_scalar() -> Result<Fr> {
    // Rejection sampling avoids both modulo bias and zero.
    let mut bytes = Zeroizing::new([0u8; 32]);
    // A faulty host that only returns invalid candidates must not hang the caller.
    for _ in 0..128 {
        crate::random::fill(bytes.as_mut())?;
        if let Ok(x) = scalar(bytes.as_ref()) {
            return Ok(x);
        }
    }
    Err(Error::Randomness)
}

/// GB/T 38635.2 H1/H2. Both reduce exactly the first 40 digest bytes.
pub(crate) fn hash_scalar(state: Sm3) -> Result<Fr> {
    let mut buf = Zeroizing::new([0u8; 40]);
    let (first, last) = buf.split_at_mut(32);
    let a = Zeroizing::new(<[u8; 32]>::from(
        state.clone().chain_update(1u32.to_be_bytes()).finalize(),
    ));
    let b = Zeroizing::new(<[u8; 32]>::from(
        state.chain_update(2u32.to_be_bytes()).finalize(),
    ));
    first.copy_from_slice(a.as_ref());
    last.copy_from_slice(b.get(..8).ok_or(Error::InvalidInput)?);
    Fr::from_hash(buf.as_ref()).ok_or(Error::InvalidKey)
}

pub(crate) fn h1(id: &[u8], hid: u8) -> Result<Fr> {
    if id.is_empty() {
        return Err(Error::InvalidInput);
    }
    hash_scalar(
        Sm3::new()
            .chain_update([1])
            .chain_update(id)
            .chain_update([hid]),
    )
}

fn extract_scalar(secret: &Option<Zeroizing<[u8; 32]>>, id: &[u8], hid: u8) -> Result<Fr> {
    let k = guard(scalar(secret.as_ref().ok_or(Error::InvalidKey)?.as_ref())?);
    let sum = guard(h1(id, hid)? + k.value);
    let inverse = guard(sum.value.inverse().ok_or(Error::InvalidKey)?);
    Ok(k.value * inverse.value)
}

// A pairing of the public master point and a fixed generator is public and
// invariant across identities. Keep its cache scoped to this key family.
macro_rules! public_pairing {
    ($key:ty, $compute:expr) => {
        impl $key {
            pub(crate) fn public_pairing(&self) -> Gt {
                *self.base.get_or_init(|| ($compute)(self.public))
            }
        }
    };
}
public_pairing!(SignMaster, |p| pairing(G1::one(), p));
public_pairing!(SignUser, |p| pairing(G1::one(), p));
public_pairing!(EncMaster, |p| pairing(p, G2::one()));
public_pairing!(EncUser, |p| pairing(p, G2::one()));

/// Public-only masters can verify but cannot issue private keys.
pub struct SignMaster {
    pub(crate) secret: Option<Zeroizing<[u8; 32]>>,
    pub(crate) public: G2,
    base: Arc<OnceLock<Gt>>,
}

/// User SM9 signing key issued by a [`SignMaster`], paired with its master public key.
pub struct SignUser {
    pub(crate) private: Zeroizing<G1>,
    pub(crate) public: G2,
    base: Arc<OnceLock<Gt>>,
}

impl SignUser {
    /// Check a signing identity against the user key and its embedded public master.
    /// Also works after importing a PEM that carries no identity string.
    pub fn matches_identity(&self, id: &[u8]) -> Result<bool> {
        let public = G2::generator_mul(h1(id, HID_SIGN)?) + self.public;
        if public.is_zero() {
            return Ok(false);
        }
        Ok(guard(pairing(*self.private, public)).value == self.public_pairing())
    }
}

impl SignMaster {
    /// Generate a fresh SM9 signing master key pair using the secure random source.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_scalar(random_scalar()?))
    }

    pub(crate) fn from_scalar(k: Fr) -> Self {
        let k = guard(k);
        Self {
            secret: Some(Zeroizing::new(k.value.to_slice())),
            public: G2::generator_mul(k.value),
            base: Arc::default(),
        }
    }

    /// Derive the user signing private key for a non-empty raw identity `id`.
    pub fn extract(&self, id: &[u8]) -> Result<SignUser> {
        let x = guard(extract_scalar(&self.secret, id, HID_SIGN)?);
        let d = guard(G1::generator_mul(x.value));
        Ok(SignUser {
            private: Zeroizing::new(d.value),
            base: self.base.clone(),
            public: self.public,
        })
    }
}

/// Public-only masters can encrypt and encapsulate but cannot issue private keys.
pub struct EncMaster {
    pub(crate) secret: Option<Zeroizing<[u8; 32]>>,
    pub(crate) public: G1,
    base: Arc<OnceLock<Gt>>,
}

/// User SM9 decryption and key-agreement key issued by an [`EncMaster`].
pub struct EncUser {
    pub(crate) private: Zeroizing<G2>,
    pub(crate) public: G1,
    base: Arc<OnceLock<Gt>>,
}

impl EncMaster {
    /// Generate a fresh SM9 encryption master key pair using the secure random source.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_scalar(random_scalar()?))
    }

    pub(crate) fn from_scalar(k: Fr) -> Self {
        let k = guard(k);
        Self {
            secret: Some(Zeroizing::new(k.value.to_slice())),
            public: G1::generator_mul(k.value),
            base: Arc::default(),
        }
    }

    /// Derive the user decryption private key for a non-empty raw identity `id`.
    pub fn extract(&self, id: &[u8]) -> Result<EncUser> {
        self.extract_for(id, HID_ENC)
    }

    pub(crate) fn extract_for(&self, id: &[u8], hid: u8) -> Result<EncUser> {
        let x = guard(extract_scalar(&self.secret, id, hid)?);
        let d = guard(G2::generator_mul(x.value));
        Ok(EncUser {
            private: Zeroizing::new(d.value),
            base: self.base.clone(),
            public: self.public,
        })
    }
}

impl EncUser {
    /// Check whether this imported user key belongs to an identity under the embedded master.
    pub fn matches_identity(&self, id: &[u8]) -> Result<bool> {
        let q = G1::generator_mul(h1(id, HID_ENC)?) + self.public;
        if q.is_zero() {
            return Ok(false);
        }
        Ok(guard(pairing(q, *self.private)).value == self.public_pairing())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_binding() -> Result<()> {
        let signer = SignMaster::generate()?.extract(b"Alice")?;
        assert!(signer.matches_identity(b"Alice")?);
        assert!(!signer.matches_identity(b"Bob")?);
        let master = EncMaster::generate()?;
        let bob = master.extract(b"Bob")?;
        assert!(bob.matches_identity(b"Bob")?);
        assert!(!bob.matches_identity(b"Alice")?);
        assert!(master.extract(b"").is_err());
        assert!(scalar(&[0; 32]).is_err());
        assert!(scalar(&[255; 32]).is_err());
        Ok(())
    }
}
