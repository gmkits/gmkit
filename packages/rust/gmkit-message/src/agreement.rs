//! Public exchange messages. Key confirmation and key release remain the
//! responsibility of the stateful SM2 and SM9 exchange sessions.
use crate::{
    Error::Invalid,
    Family, Kind, Result,
    der::{self, octets, seq, tlv},
    identity, sequence, unwrap, wrap,
};

/// Public fields of a `KeyAgreementInfo` message, borrowed from the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgreementInfo<'a> {
    /// Version 1 agreement fields for the SM2 participant.
    Sm2 {
        /// Ephemeral SEC1 public point, 33 bytes compressed or 65 bytes uncompressed.
        point: &'a [u8],
        /// Participant's complete DER X.509 certificate with an SM2 public key.
        certificate: &'a [u8],
        /// Raw user ID octets carried verbatim on the wire, including a zero-length ID.
        ///
        /// Note that the wire `KeyAgreementInfo` format encodes `user_id` as an
        /// arbitrary DER `OCTET STRING` within message size bounds, whereas feeding
        /// `user_id` into an SM2 key-exchange session (`ZA`/`ZB`) requires
        /// `user_id.len() < 8192` bytes (16-bit `ENTL` bit-length limit).
        user_id: &'a [u8],
    },
    /// Version 2 agreement fields for the SM9 participants.
    Sm9 {
        /// Raw ephemeral G1 point, 33 bytes compressed or 65 bytes uncompressed.
        point: &'a [u8],
        /// Initiator's full DER `Identifier`.
        initiator: &'a [u8],
        /// Responder's full DER `Identifier`, regardless of which party sends this value.
        responder: &'a [u8],
        /// One-byte private key generation function identifier. The default is 3.
        hid: u8,
    },
}
impl<'a> AgreementInfo<'a> {
    /// Encode the full DER `ContentInfo`, omitting the SM9 `hid` when it equals 3.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let (f, body) = match *self {
            Self::Sm2 {
                point,
                certificate,
                user_id,
            } => {
                gmkit::sm2::PublicKey::from_sec1(point)?;
                identity::issuer_and_serial(certificate)?;
                (
                    Family::Sm2,
                    seq(&[
                        &der::integer(1)?,
                        &tlv(3, &[&[0], point])?,
                        certificate,
                        &octets(user_id)?,
                    ])?,
                )
            }
            Self::Sm9 {
                point,
                initiator,
                responder,
                hid,
            } => {
                identity::sm9_id(initiator)?;
                identity::sm9_id(responder)?;
                let explicit = if hid == 3 {
                    Vec::new()
                } else {
                    octets(&[hid])?
                };
                (
                    Family::Sm9,
                    seq(&[
                        &der::integer(2)?,
                        &gmkit::sm9::kem_to_der(point)?,
                        &octets(initiator)?,
                        &octets(responder)?,
                        &explicit,
                    ])?,
                )
            }
        };
        wrap(f, Kind::KeyAgreementInfo, &body)
    }
    /// Check the structure and public point, then borrow the public fields.
    /// The application must validate peer credentials and confirm the session key.
    pub fn parse(input: &'a [u8]) -> Result<Self> {
        let (f, k, body) = unwrap(input)?;
        if k != Kind::KeyAgreementInfo {
            return Err(Invalid);
        }
        Self::from_body(f, body)
    }
    pub(crate) fn from_body(f: Family, body: &'a [u8]) -> Result<Self> {
        let mut r = sequence(body)?;
        if Some(r.byte_int()?) != f.version(Kind::KeyAgreementInfo) {
            return Err(Invalid);
        }
        let point = r.take(3)?.strip_prefix(&[0]).ok_or(Invalid)?;
        let value = match f {
            Family::Sm2 => {
                gmkit::sm2::PublicKey::from_sec1(point)?;
                let certificate = r.full(0x30)?;
                identity::issuer_and_serial(certificate)?;
                Self::Sm2 {
                    point,
                    certificate,
                    user_id: r.take(4)?,
                }
            }
            Family::Sm9 => {
                gmkit::sm9::transcode_g1(point, false)?;
                let initiator = r.take(4)?;
                let responder = r.take(4)?;
                identity::sm9_id(initiator)?;
                identity::sm9_id(responder)?;
                let hid = if r.next_is(4) {
                    match r.take(4)? {
                        [v] if *v != 3 => *v,
                        _ => return Err(Invalid),
                    }
                } else {
                    3
                };
                Self::Sm9 {
                    point,
                    initiator,
                    responder,
                    hid,
                }
            }
        };
        r.finish()?;
        Ok(value)
    }
}
