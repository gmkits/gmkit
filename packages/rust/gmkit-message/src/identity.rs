//! Wire identities. Parsing does not validate trust, validity at the current
//! time, or the association between a private key and an asserted identifier.
use crate::{
    Error::Invalid,
    Family, Result,
    der::{self, Reader, octets, seq, tlv},
    oid, sequence,
};

/// Build a DER `IssuerAndSerialNumber` from an encoded issuer `Name` and
/// a positive certificate serial. Use [sm2_bytes] for serials larger than `u64`.
pub fn sm2(issuer_der: &[u8], serial: u64) -> Result<Vec<u8>> {
    let bytes = serial.to_be_bytes();
    let offset = bytes.iter().position(|b| *b != 0).ok_or(Invalid)?;
    sm2_bytes(issuer_der, &bytes[offset..])
}
/// Build a DER `IssuerAndSerialNumber` using the issuer's DER `Name` and
/// a minimal unsigned big-endian serial. The serial must be positive.
/// Any sign padding added during encoding counts toward the 20-byte limit.
pub fn sm2_bytes(issuer_der: &[u8], serial: &[u8]) -> Result<Vec<u8>> {
    let first = serial.first().copied().ok_or(Invalid)?;
    if first == 0 || serial.len() > 20 {
        return Err(Invalid);
    }
    let padding: &[u8] = if first >= 128 { &[0] } else { &[] };
    let id = seq(&[issuer_der, &tlv(2, &[padding, serial])?])?;
    validate(Family::Sm2, &id)?;
    Ok(id)
}

pub(crate) fn name(der: &[u8]) -> Result<()> {
    let mut dn = sequence(der)?;
    while !dn.is_empty() {
        let mut rdn = Reader::new(dn.take(0x31)?);
        if rdn.is_empty() {
            return Err(Invalid);
        }
        while !rdn.is_empty() {
            let mut pair = sequence(rdn.full(0x30)?)?;
            pair.take(6)?;
            pair.any()?;
            pair.finish()?;
        }
    }
    Ok(())
}
fn positive_serial(serial: &[u8]) -> Result<()> {
    if !matches!(serial, [0..=127, ..]) || serial == [0] || serial.len() > 20 {
        return Err(Invalid);
    }
    Ok(())
}
/// Check the complete DER identity against the selected family. This checks
/// syntax and time ordering only. The caller establishes current validity and trust.
pub fn validate(f: Family, id: &[u8]) -> Result<()> {
    match f {
        Family::Sm2 => {
            der::validate(id)?;
            let mut s = sequence(id)?;
            name(s.full(0x30)?)?;
            positive_serial(s.take(2)?)?;
            Ok(s.finish()?)
        }
        Family::Sm9 => sm9_id(id).map(|_| ()),
    }
}
/// Encode a minimal GM/T 0090 `Identifier` from nonempty binary identity data
/// and the UTC start time in `YYYYMMDDhhmmssZ` form, with seconds required.
pub fn sm9(id: &[u8], valid_start: &str) -> Result<Vec<u8>> {
    let wire = seq(&[
        oid::SM9,
        &tlv(12, &[b"SM9"])?,
        &octets(id)?,
        &tlv(24, &[valid_start.as_bytes()])?,
    ])?;
    validate(Family::Sm9, &wire)?;
    Ok(wire)
}
fn explicit<'a>(r: &mut Reader<'a>, tag: u8, inner: u8) -> Result<&'a [u8]> {
    let mut fields = Reader::new(r.take(tag)?);
    let raw = fields.take(inner)?;
    fields.finish()?;
    Ok(raw)
}
/// Extract the original octets. Do not re-encode them through text.
pub fn sm9_id(identifier: &[u8]) -> Result<&[u8]> {
    der::validate(identifier)?;
    let mut s = sequence(identifier)?;
    if s.full(6)? != oid::SM9 || s.take(12)? != b"SM9" {
        return Err(Invalid);
    }
    let id = s.take(4)?;
    if id.is_empty() {
        return Err(Invalid);
    }
    if s.next_is(0xa0) && !matches!(explicit(&mut s, 0xa0, 2)?, [0..=127, ..]) {
        return Err(Invalid);
    }
    let start = s.take(24)?;
    if s.next_is(0xa1) && explicit(&mut s, 0xa1, 24)? < start {
        return Err(Invalid);
    }
    if s.next_is(0xa2) {
        explicit(&mut s, 0xa2, 4)?;
    }
    s.finish()?;
    Ok(id)
}

/// Check the X.509 envelope and derive the key locator, without establishing trust.
pub fn issuer_and_serial(certificate: &[u8]) -> Result<Vec<u8>> {
    der::validate(certificate)?;
    let mut cert = sequence(certificate)?;
    let mut tbs = sequence(cert.full(0x30)?)?;
    let algorithm = cert.full(0x30)?;
    if !matches!(cert.take(3)?, [0, _, ..]) {
        return Err(Invalid);
    }
    cert.finish()?;
    if tbs.next_is(0xa0) && !matches!(explicit(&mut tbs, 0xa0, 2)?, [1 | 2]) {
        return Err(Invalid);
    }
    let serial = tbs.full(2)?;
    if tbs.full(0x30)? != algorithm {
        return Err(Invalid);
    }
    let issuer = tbs.full(0x30)?;
    let mut validity = sequence(tbs.full(0x30)?)?;
    for _ in 0..2 {
        if !matches!(validity.any()?.first(), Some(23 | 24)) {
            return Err(Invalid);
        }
    }
    validity.finish()?;
    name(tbs.full(0x30)?)?;
    let spki = tbs.full(0x30)?;
    gmkit::sm2::PublicKey::from_spki_der(spki)?;
    for tag in [0x81, 0x82, 0xa3] {
        if tbs.next_is(tag) {
            tbs.take(tag)?;
        }
    }
    tbs.finish()?;
    let id = seq(&[issuer, serial])?;
    validate(Family::Sm2, &id)?;
    Ok(id)
}
