use crate::keys::{HID_ENC, h1, random_scalar};
use crate::math::{Fr, G1, pairing};
use crate::secret::guard;
use crate::{EncMaster, EncUser, Error, MAX_DERIVED_KEY_BYTES, Result, der, kem_to_der, points};
use sm3::{Digest, Sm3};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) fn check_length(len: usize) -> Result<()> {
    if !(1..=MAX_DERIVED_KEY_BYTES).contains(&len) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub(crate) fn kdf(parts: &[&[u8]], len: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut state = Sm3::new();
    for part in parts {
        state.update(part);
    }
    let mut key = Zeroizing::new(vec![0; len]);
    for (counter, buf) in (1u32..).zip(key.chunks_mut(32)) {
        let block = Zeroizing::new(<[u8; 32]>::from(
            state.clone().chain_update(counter.to_be_bytes()).finalize(),
        ));
        buf.copy_from_slice(block.get(..buf.len()).ok_or(Error::InvalidInput)?);
    }
    Ok(key)
}

/// KEM and IBE have the same transcript. Only the number of checked bytes differs.
pub(crate) struct Derivation {
    checked: usize,
    len: usize,
}

impl Derivation {
    pub(crate) fn new(checked: usize, extra: usize) -> Result<Self> {
        let len = checked.checked_add(extra).ok_or(Error::InvalidInput)?;
        if checked == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(Self { checked, len })
    }
    fn derive(&self, c: G1, w: &[u8], id: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let key = kdf(&[&c.to_slice(), w, id], self.len)?;
        #[cfg(test)]
        let key = tests::inject_zero(key, self.checked);
        let first = key.get(..self.checked).ok_or(Error::InvalidInput)?;
        let combined = first.iter().fold(0u8, |acc, byte| acc | byte);
        Ok(if bool::from(combined.ct_eq(&0)) {
            None
        } else {
            Some(key)
        })
    }
}

/// Only the ciphertext is sent to the other party. The secret stays local.
pub struct KemEncapsulation {
    /// Derived shared secret key bytes (zeroized on drop).
    pub secret: Zeroizing<Vec<u8>>,
    /// Encapsulated G1 point (`65` bytes uncompressed or `33` bytes compressed).
    pub ciphertext: Vec<u8>,
}

impl KemEncapsulation {
    /// SM9KeyPackage includes the secret key. For protected local storage only.
    pub fn to_package_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        check_length(self.secret.len())?;
        let k = Zeroizing::new(der::tlv(4, &[&self.secret])?);
        Ok(Zeroizing::new(der::tlv(
            0x30,
            &[&k, &kem_to_der(&self.ciphertext)?],
        )?))
    }

    /// Parse an ASN.1 DER `SM9KeyPackage` containing both the secret key and G1 point.
    pub fn from_package_der(encoded: &[u8]) -> Result<Self> {
        let mut input = der::Reader::new(encoded);
        let mut seq = der::Reader::new(input.take(0x30)?);
        input.finish()?;
        let key = seq.take(4)?;
        check_length(key.len())?;
        let c = seq.bits()?;
        points::g1(c)?;
        seq.finish()?;
        Ok(Self {
            secret: Zeroizing::new(key.to_vec()),
            ciphertext: c.to_vec(),
        })
    }
}

impl EncMaster {
    /// Encapsulate a `length`-byte shared secret for raw recipient identity `id`.
    pub fn encapsulate(
        &self,
        id: &[u8],
        length: usize,
        compressed: bool,
    ) -> Result<KemEncapsulation> {
        check_length(length)?;
        self.seal_material(id, Derivation::new(length, 0)?, compressed, random_scalar)
    }

    pub(crate) fn seal_material(
        &self,
        id: &[u8],
        config: Derivation,
        compressed: bool,
        mut random: impl FnMut() -> Result<Fr>,
    ) -> Result<KemEncapsulation> {
        let q = G1::generator_mul(h1(id, HID_ENC)?) + self.public;
        if q.is_zero() {
            return Err(Error::InvalidKey);
        }
        let g = self.public_pairing();
        loop {
            let r = guard(random()?);
            let c = q * r.value;
            let power = guard(g.pow(r.value));
            let w = Zeroizing::new(power.value.to_slice());
            if let Some(secret) = config.derive(c, w.as_ref(), id)? {
                return Ok(KemEncapsulation {
                    secret,
                    ciphertext: points::encode_g1(c, compressed),
                });
            }
        }
    }
}

impl EncUser {
    /// Accepts raw compressed or uncompressed C. Use kem_from_der for SM9KeyBlob1.
    pub fn decapsulate(
        &self,
        id: &[u8],
        ciphertext: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        check_length(length)?;
        self.open_material(id, ciphertext, Derivation::new(length, 0)?)
    }

    pub(crate) fn open_material(
        &self,
        id: &[u8],
        raw: &[u8],
        config: Derivation,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if id.is_empty() {
            return Err(Error::InvalidInput);
        }
        let c = points::g1(raw)?;
        let pair = guard(pairing(c, *self.private));
        let w = Zeroizing::new(pair.value.to_slice());
        config
            .derive(c, w.as_ref(), id)?
            .ok_or(Error::Authentication)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys::scalar;
    use hex_literal::hex;
    use std::cell::Cell;

    thread_local! {
        pub(crate) static ZERO_NEXT: Cell<bool> = const {Cell::new(false)};
    }
    pub(super) fn inject_zero(mut key: Zeroizing<Vec<u8>>, n: usize) -> Zeroizing<Vec<u8>> {
        if ZERO_NEXT.replace(false) {
            key.split_at_mut(n).0.fill(0);
        }
        key
    }

    pub(crate) fn sample_master() -> Result<EncMaster> {
        Ok(EncMaster::from_scalar(scalar(&hex!(
            "0001EDEE 3778F441 F8DEA3D9 FA0ACC4E 07EE36C9 3F9A0861 8AF4AD85 CEDE1C22"
        ))?))
    }

    #[test]
    fn bob_kem() -> Result<()> {
        // GB/T 38635.2-2020 A.4, GB/T 41389-2022 A.6
        let c = hex!("04 1EDEE2C3 F4659144 91DE44CE FB2CB434 AB02C308 D9DC5E20 67B4FED5 AAAC8A0F"
            "1C9B4C43 5ECA35AB 83BB7341 74C0F78F DE81A533 74AFF3B3 602BBC5E 37BE9A4C");
        let k = hex!("4FF5CF86 D2AD40C8 F4BAC98D 76ABDBDE 0C0E2F0A 829D3F91 1EF5B2BC E0695480");
        let m = sample_master()?;
        let r = hex!("000074015F8489C01EF4270456F9E6475BFB602BDE7F33FD482AB4E3684A6722");
        let pair = m.seal_material(b"Bob", Derivation::new(32, 0)?, false, || scalar(&r))?;
        assert_eq!(pair.ciphertext, c);
        assert_eq!(pair.secret.as_slice(), k);
        let user = m.extract(b"Bob")?;
        assert_eq!(user.decapsulate(b"Bob", &c, 32)?.as_slice(), k);
        assert_eq!(
            user.decapsulate(b"Bob", &crate::transcode_g1(&c, true)?, 32)?
                .as_slice(),
            k
        );
        assert!(user.decapsulate(b"Bob", &kem_to_der(&c)?, 32).is_err());
        let package = KemEncapsulation {
            ciphertext: c.to_vec(),
            secret: Zeroizing::new(k.to_vec()),
        }
        .to_package_der()?;
        assert_eq!(package.len(), 104);
        let decoded = KemEncapsulation::from_package_der(&package)?;
        assert_eq!(decoded.ciphertext, c);
        assert_eq!(decoded.secret.as_slice(), k);
        crate::observed("fixed-kem", "pass", &[b"Bob", &c, &k]);
        Ok(())
    }

    #[test]
    fn kem_lengths() -> Result<()> {
        let m = EncMaster::generate()?;
        let user = m.extract(b"Bob")?;
        for len in [0, 1025, usize::MAX] {
            assert!(m.encapsulate(b"Bob", len, false).is_err());
            assert!(
                user.decapsulate(b"Bob", &G1::one().to_uncompressed(), len)
                    .is_err()
            );
        }
        for len in [1, 16, 32, 1024] {
            ZERO_NEXT.set(true);
            let pair = m.encapsulate(b"Bob", len, true)?;
            assert_eq!(pair.secret.len(), len);
            assert_eq!(
                pair.secret,
                user.decapsulate(b"Bob", &pair.ciphertext, len)?
            );
            ZERO_NEXT.set(true);
            assert!(user.decapsulate(b"Bob", &pair.ciphertext, len).is_err());
        }
        Ok(())
    }
}
