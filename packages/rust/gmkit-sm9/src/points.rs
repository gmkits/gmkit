//! The group is selected by the enclosing SM9 field, never inferred from size.
//! In particular compressed G2 and uncompressed G1 both occupy 65 bytes.
use crate::{Error, Result, der};
use sm9_core::{G1, G2, Group};

pub(crate) fn g1(raw: &[u8]) -> Result<G1> {
    let point = match (raw.first(), raw.len()) {
        (Some(4), 65) => G1::from_uncompressed(raw),
        (Some(2 | 3), 33) => G1::from_compressed(raw),
        _ => return Err(Error::InvalidInput),
    }
    .map_err(|_| Error::InvalidInput)?;
    // A field parser may reduce a non-canonical integer. Require exact round trip.
    if point.is_zero()
        || zeroize::Zeroizing::new(encode_g1(point, raw.len() == 33)).as_slice() != raw
    {
        return Err(Error::InvalidInput);
    }
    Ok(point)
}

pub(crate) fn g2(raw: &[u8]) -> Result<G2> {
    // sm9_core's AffineG2 constructor checks both curve and subgroup membership.
    let point = match (raw.first(), raw.len()) {
        (Some(4), 129) => G2::from_uncompressed(raw),
        (Some(2 | 3), 65) => G2::from_compressed(raw),
        _ => return Err(Error::InvalidInput),
    }
    .map_err(|_| Error::InvalidInput)?;
    if point.is_zero()
        || zeroize::Zeroizing::new(encode_g2(point, raw.len() == 65)).as_slice() != raw
    {
        return Err(Error::InvalidInput);
    }
    Ok(point)
}

pub(crate) fn encode_g1(p: G1, compressed: bool) -> Vec<u8> {
    if compressed {
        p.to_compressed().to_vec()
    } else {
        p.to_uncompressed().to_vec()
    }
}

pub(crate) fn encode_g2(p: G2, compressed: bool) -> Vec<u8> {
    if compressed {
        p.to_compressed().to_vec()
    } else {
        p.to_uncompressed().to_vec()
    }
}

/// Validate and re-encode a G1 point.
pub fn transcode_g1(raw: &[u8], compressed: bool) -> Result<Vec<u8>> {
    Ok(encode_g1(g1(raw)?, compressed))
}

/// Validate and re-encode a G2 point (high coefficient first).
pub fn transcode_g2(raw: &[u8], compressed: bool) -> Result<Vec<u8>> {
    Ok(encode_g2(g2(raw)?, compressed))
}

/// Wrap raw KEM C as a DER BIT STRING (SM9KeyBlob1), preserving compression.
pub fn kem_to_der(raw: &[u8]) -> Result<Vec<u8>> {
    g1(raw)?;
    der::bits(raw)
}

/// Decode a DER SM9KeyBlob1 to the raw KEM ciphertext accepted by decapsulation.
pub fn kem_from_der(encoded: &[u8]) -> Result<Vec<u8>> {
    let mut input = der::Reader::new(encoded);
    let raw = input.bits()?;
    input.finish()?;
    g1(raw)?;
    Ok(raw.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn point_forms() -> Result<()> {
        for p in [G1::one(), -G1::one()] {
            let raw = p.to_uncompressed();
            let compressed = transcode_g1(&raw, true)?;
            assert_eq!(compressed.len(), 33);
            assert_eq!(transcode_g1(&compressed, false)?, raw);
            assert_eq!(kem_to_der(&raw)?.len(), 68);
            assert_eq!(kem_from_der(&kem_to_der(&compressed)?)?, compressed);
        }
        for p in [G2::one(), -G2::one()] {
            let raw = p.to_uncompressed();
            let compressed = transcode_g2(&raw, true)?;
            assert_eq!(compressed.len(), 65);
            assert_eq!(transcode_g2(&compressed, false)?, raw);
            assert_eq!(compressed.first().copied(), raw.last().map(|b| 2 | (b & 1)));
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_or_trailing_data() -> Result<()> {
        for raw in [
            &[][..],
            &[0],
            &[4; 33],
            &[6; 65],
            &[4; 64],
            &[4; 66],
            &[4; 129],
        ] {
            assert!(g1(raw).is_err());
            assert!(g2(raw).is_err());
        }
        let mut der = kem_to_der(&G1::one().to_uncompressed())?;
        der.push(0);
        assert!(kem_from_der(&der).is_err());
        Ok(())
    }
}
