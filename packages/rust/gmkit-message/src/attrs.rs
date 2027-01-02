//! Attribute sets are checked before changing their outer tag for IMPLICIT use.
use crate::{
    Error::Invalid,
    Result,
    der::{self, Reader},
    sequence,
};

/// Attribute type used by the interoperable signed-attributes profile.
pub const MESSAGE_DIGEST: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04";

/// Check a nonempty DER `SET OF Attribute` with unique type OIDs and a
/// nonempty value set for each attribute. The application must interpret
/// the values according to its own protocol.
pub fn validate(set_der: &[u8]) -> Result<()> {
    der::validate(set_der)?;
    let mut attrs = Reader::new(Reader::new(set_der).take(0x31)?);
    if attrs.is_empty() {
        return Err(Invalid);
    }
    let mut types = std::collections::BTreeSet::new();
    while !attrs.is_empty() {
        let mut attr = sequence(attrs.full(0x30)?)?;
        if !types.insert(attr.full(6)?) || attr.take(0x31)?.is_empty() {
            return Err(Invalid);
        }
        attr.finish()?;
    }
    Ok(())
}
