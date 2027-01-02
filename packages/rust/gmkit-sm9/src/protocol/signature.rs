use crate::keys::{HID_SIGN, h1, hash_scalar, random_scalar, scalar};
use crate::math::{Fr, G1, G2, pairing};
use crate::secret::guard;
use crate::{Result, SignMaster, SignUser, der, points};
use sm3::{Digest, Sm3};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Streaming message state. The key is supplied only at finalization, as in v1.
/// Finishing consumes the context so that it cannot be reused accidentally.
pub struct SignContext(Sm3);

impl Default for SignContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SignContext {
    /// Create a new streaming SM9 `H2` message hashing context.
    pub fn new() -> Self {
        Self(Sm3::new().chain_update([2]))
    }

    /// Feed message bytes into the streaming SM9 signature context.
    pub fn update(&mut self, data: &[u8]) -> Result<()> {
        self.0.update(data);
        Ok(())
    }

    /// Consume the context and produce a standard uncompressed-point ASN.1 DER SM9 signature.
    pub fn sign(self, user: &SignUser) -> Result<Vec<u8>> {
        self.sign_with(user, random_scalar, false)
    }

    /// Consume the context and produce a compact compressed-point ASN.1 DER SM9 signature.
    pub fn sign_compressed(self, user: &SignUser) -> Result<Vec<u8>> {
        self.sign_with(user, random_scalar, true)
    }

    fn sign_with(
        self,
        user: &SignUser,
        mut random: impl FnMut() -> Result<Fr>,
        compressed: bool,
    ) -> Result<Vec<u8>> {
        let g = user.public_pairing();
        loop {
            let r = guard(random()?);
            let power = guard(g.pow(r.value));
            let w = Zeroizing::new(power.value.to_slice());
            let h = hash_scalar(self.0.clone().chain_update(w.as_slice()))?;
            let l = guard(r.value - h);
            if l.value.is_zero() {
                continue;
            }
            let s = points::encode_g1(*user.private * l.value, compressed);
            return der::tlv(0x30, &[&der::tlv(4, &[&h.to_slice()])?, &der::bits(&s)?]);
        }
    }

    /// Consume the context and verify an ASN.1 DER SM9 `signature` for raw identity `id`.
    pub fn verify(self, master: &SignMaster, id: &[u8], signature: &[u8]) -> Result<bool> {
        let hash = h1(id, HID_SIGN)?;
        let Ok((h, s)) = parse(signature) else {
            return Ok(false);
        };
        let p = G2::generator_mul(hash) + master.public;
        if p.is_zero() {
            return Ok(false);
        }
        let t = master.public_pairing().pow(h);
        let w = pairing(s, p) * t;
        let computed = hash_scalar(self.0.chain_update(w.to_slice()))?;
        Ok(bool::from(computed.to_slice().ct_eq(&h.to_slice())))
    }
}

fn parse(signature: &[u8]) -> Result<(Fr, G1)> {
    let mut reader = der::Reader::new(signature);
    let mut seq = der::Reader::new(reader.take(0x30)?);
    reader.finish()?;
    let h = scalar(seq.take(4)?)?;
    let s = points::g1(seq.bits()?)?;
    seq.finish()?;
    Ok((h, s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    fn message() -> Result<SignContext> {
        let mut state = SignContext::new();
        for chunk in [b"Chinese ".as_slice(), b"", b"IBS standard"] {
            state.update(chunk)?;
        }
        Ok(state)
    }

    // GB/T 38635.2-2020 A.2, wrapped as SEQUENCE { h OCTET STRING, S BIT STRING }.
    #[test]
    fn alice_signature() -> Result<()> {
        let ks = hex!("000130E78459D78545CB54C587E02CF480CE0B66340F319F348A1D5B1F2DC5F4");
        let r = hex!("00033C8616B06704813203DFD00965022ED15975C662337AED648835DC4B1CBE");
        let expected = hex!("30660420"
            "823C4B21 E4BD2DFE 1ED92C60 6653E996 66856315 2FC33F55 D7BFBB9B D9705ADB"
            "03420004 73BF9692 3CE58B6A D0E13E96 43A406D8 EB98417C 50EF1B29 CEF9ADB4 8B6D598C"
            "856712F1 C2E0968A B7769F42 A99586AE D139D5B8 B3E15891 827CC2AC ED9BAA05");
        let m = SignMaster::from_scalar(scalar(&ks)?);
        let alice = m.extract(b"Alice")?;
        assert_eq!(
            message()?.sign_with(&alice, || scalar(&r), false)?,
            expected
        );
        assert!(message()?.verify(&m, b"Alice", &expected)?);
        assert!(!message()?.verify(&m, b"Bob", &expected)?);
        assert!(!message()?.verify(&m, b"Alice", &[0; 104])?);
        crate::observed(
            "fixed-signature",
            "pass",
            &[b"Alice", b"Chinese IBS standard", &expected],
        );
        let compressed = message()?.sign_compressed(&alice)?;
        assert!(message()?.verify(&m, b"Alice", &compressed)?);
        Ok(())
    }
}
