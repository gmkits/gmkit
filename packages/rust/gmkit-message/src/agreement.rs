//! Public exchange messages. Key confirmation and key release remain the
//! responsibility of the stateful SM2 and SM9 exchange sessions.
use crate::{
    Error::Invalid,
    Family, Kind, Result,
    der::{self, octets, seq, tlv},
    identity, sequence, unwrap, wrap,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgreementInfo<'a> {
    Sm2 {
        point: &'a [u8],
        certificate: &'a [u8],
        user_id: &'a [u8],
    },
    Sm9 {
        point: &'a [u8],
        initiator: &'a [u8],
        responder: &'a [u8],
        hid: u8,
    },
}
impl<'a> AgreementInfo<'a> {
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
