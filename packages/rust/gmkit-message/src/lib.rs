#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use der::{Reader, integer, octets, seq, tlv};
use gmkit::sm3;
pub use gmkit_asn1 as der;
pub mod agreement;
pub mod attrs;
pub mod identity;
pub mod oid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unsupported,
    Limit,
    Authentication,
    Random,
}
pub type Result<T> = std::result::Result<T, Error>;
use Error::{Authentication, Invalid, Unsupported};

impl From<der::Error> for Error {
    fn from(e: der::Error) -> Self {
        match e {
            der::Error::Limit => Self::Limit,
            der::Error::Invalid => Invalid,
        }
    }
}
impl From<gmkit::Error> for Error {
    fn from(e: gmkit::Error) -> Self {
        match e {
            gmkit::Error::RandomUnavailable => Self::Random,
            gmkit::Error::AuthenticationFailed
            | gmkit::Error::InvalidSignature
            | gmkit::Error::InvalidPadding => Authentication,
            _ => Invalid,
        }
    }
}
impl From<gmkit::sm9::Error> for Error {
    fn from(e: gmkit::sm9::Error) -> Self {
        match e {
            gmkit::sm9::Error::Randomness => Self::Random,
            gmkit::sm9::Error::Authentication => Authentication,
            _ => Invalid,
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GMKit message: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Sm2,
    Sm9,
}

/// Stable API codes. The two families use different OID arcs for the last two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Data = 1,
    SignedData,
    EnvelopedData,
    SignedAndEnvelopedData,
    EncryptedData,
    KeyAgreementInfo,
    DigestedData,
    AuthEnvelopedData,
}
impl Kind {
    pub const ALL: [Self; 8] = [
        Self::Data,
        Self::SignedData,
        Self::EnvelopedData,
        Self::SignedAndEnvelopedData,
        Self::EncryptedData,
        Self::KeyAgreementInfo,
        Self::DigestedData,
        Self::AuthEnvelopedData,
    ];
}

impl Family {
    /// Complete DER identifier for this profile. ABI type codes and OID arcs
    /// are distinct, particularly for SM2 digest and authenticated envelopes.
    pub const fn oid(self, kind: Kind) -> &'static [u8] {
        match (self, kind) {
            (Self::Sm2, Kind::Data) => oid::SM2_DATA,
            (Self::Sm2, Kind::SignedData) => oid::SM2_SIGNED_DATA,
            (Self::Sm2, Kind::EnvelopedData) => oid::SM2_ENVELOPED_DATA,
            (Self::Sm2, Kind::SignedAndEnvelopedData) => oid::SM2_SIGNED_AND_ENVELOPED_DATA,
            (Self::Sm2, Kind::EncryptedData) => oid::SM2_ENCRYPTED_DATA,
            (Self::Sm2, Kind::KeyAgreementInfo) => oid::SM2_KEY_AGREEMENT_INFO,
            (Self::Sm2, Kind::DigestedData) => oid::SM2_DIGESTED_DATA,
            (Self::Sm2, Kind::AuthEnvelopedData) => oid::SM2_AUTH_ENVELOPED_DATA,
            (Self::Sm9, Kind::Data) => oid::SM9_DATA,
            (Self::Sm9, Kind::SignedData) => oid::SM9_SIGNED_DATA,
            (Self::Sm9, Kind::EnvelopedData) => oid::SM9_ENVELOPED_DATA,
            (Self::Sm9, Kind::SignedAndEnvelopedData) => oid::SM9_SIGNED_AND_ENVELOPED_DATA,
            (Self::Sm9, Kind::EncryptedData) => oid::SM9_ENCRYPTED_DATA,
            (Self::Sm9, Kind::KeyAgreementInfo) => oid::SM9_KEY_AGREEMENT_INFO,
            (Self::Sm9, Kind::DigestedData) => oid::SM9_DIGESTED_DATA,
            (Self::Sm9, Kind::AuthEnvelopedData) => oid::SM9_AUTH_ENVELOPED_DATA,
        }
    }
    pub fn kind(self, oid: &[u8]) -> Result<Kind> {
        Kind::ALL
            .into_iter()
            .find(|&k| self.oid(k) == oid)
            .ok_or(Unsupported)
    }
    /// Version of each structure. For SM9 signed envelopes the caller selects v1 or v2.
    pub fn version(self, kind: Kind) -> Option<u8> {
        use Kind::*;
        match (self, kind) {
            (_, Data) | (Self::Sm9, SignedAndEnvelopedData) => None,
            (Self::Sm9, _) | (_, EnvelopedData | EncryptedData) => Some(2),
            _ => Some(1),
        }
    }
}

/// The optional body is a single explicitly wrapped DER value.
#[derive(Debug, Clone, Copy)]
pub struct ContentInfo<'a> {
    pub family: Family,
    pub kind: Kind,
    pub body: Option<&'a [u8]>,
}

impl<'a> ContentInfo<'a> {
    /// Structural parse. Use [inspect] to also validate the body schema.
    pub fn parse(input: &'a [u8]) -> Result<Self> {
        der::validate(input)?;
        let mut r = sequence(input)?;
        let typ = r.full(6)?;
        let (family, kind) = [Family::Sm2, Family::Sm9]
            .into_iter()
            .find_map(|f| f.kind(typ).ok().map(|k| (f, k)))
            .ok_or(Unsupported)?;
        let body = if r.next_is(0xa0) {
            let contents = r.take(0xa0)?;
            let mut one = Reader::new(contents);
            one.any()?;
            one.finish()?;
            Some(contents)
        } else {
            None
        };
        r.finish()?;
        Ok(Self { family, kind, body })
    }
    pub fn encode(self) -> Result<Vec<u8>> {
        if let Some(body) = self.body {
            der::validate(body)?;
            wrap(self.family, self.kind, body)
        } else {
            Ok(seq(&[self.family.oid(self.kind)])?)
        }
    }
}
fn sequence(bytes: &[u8]) -> Result<Reader<'_>> {
    let mut one = Reader::new(bytes);
    let inner = one.take(0x30)?;
    one.finish()?;
    Ok(Reader::new(inner))
}
fn wrap(f: Family, k: Kind, body: &[u8]) -> Result<Vec<u8>> {
    let encoded = seq(&[f.oid(k), &tlv(0xa0, &[body])?])?;
    // Nesting independently valid fields must also respect the aggregate budget.
    der::validate(&encoded)?;
    Ok(encoded)
}
fn unwrap(input: &[u8]) -> Result<(Family, Kind, &[u8])> {
    let ci = ContentInfo::parse(input)?;
    Ok((ci.family, ci.kind, ci.body.ok_or(Invalid)?))
}
pub fn data(f: Family, bytes: &[u8]) -> Result<Vec<u8>> {
    wrap(f, Kind::Data, &octets(bytes)?)
}
pub fn read_data(input: &[u8]) -> Result<(Family, &[u8])> {
    let (f, k, body) = unwrap(input)?;
    if k != Kind::Data {
        return Err(Invalid);
    }
    Ok((f, Reader::new(body).take(4)?))
}
fn encapsulate(f: Family, bytes: &[u8], detached: bool) -> Result<Vec<u8>> {
    let typ = f.oid(Kind::Data);
    if detached {
        Ok(seq(&[typ])?)
    } else {
        data(f, bytes)
    }
}
fn encapsulated(f: Family, encoded: &[u8]) -> Result<Option<&[u8]>> {
    let ci = ContentInfo::parse(encoded)?;
    if ci.family != f || ci.kind != Kind::Data {
        return Err(Unsupported);
    }
    ci.body
        .map(|item| Reader::new(item).take(4).map_err(Error::from))
        .transpose()
}
fn resolve<'a>(embedded: Option<&'a [u8]>, detached: Option<&'a [u8]>) -> Result<&'a [u8]> {
    match (embedded, detached) {
        (Some(b), None) | (None, Some(b)) => Ok(b),
        _ => Err(Invalid),
    }
}
fn sm3_algorithm() -> Result<Vec<u8>> {
    Ok(seq(&[oid::SM3_256])?)
}
fn check_algorithm(algorithm: &[u8], accepted: &[&[u8]]) -> Result<()> {
    let mut r = sequence(algorithm)?;
    if !accepted.contains(&r.full(6)?) {
        return Err(Unsupported);
    }
    if r.next_is(5) && !r.take(5)?.is_empty() {
        return Err(Invalid);
    }
    Ok(r.finish()?)
}
fn check_sm3(algorithm: &[u8]) -> Result<()> {
    check_algorithm(algorithm, &[oid::SM3_256, oid::SM3])
}
pub fn digest(f: Family, bytes: &[u8], detached: bool) -> Result<Vec<u8>> {
    let version = f.version(Kind::DigestedData).ok_or(Invalid)?;
    wrap(
        f,
        Kind::DigestedData,
        &seq(&[
            &integer(version)?,
            &sm3_algorithm()?,
            &encapsulate(f, bytes, detached)?,
            &octets(&sm3::digest(bytes))?,
        ])?,
    )
}
struct DigestInfo<'a> {
    content: Option<&'a [u8]>,
    hash: &'a [u8],
}
fn parse_digest(f: Family, body: &[u8]) -> Result<DigestInfo<'_>> {
    let mut r = sequence(body)?;
    if Some(r.byte_int()?) != f.version(Kind::DigestedData) {
        return Err(Invalid);
    }
    check_sm3(r.full(0x30)?)?;
    let content = encapsulated(f, r.full(0x30)?)?;
    let hash = r.take(4)?;
    if hash.len() != 32 {
        return Err(Invalid);
    }
    r.finish()?;
    Ok(DigestInfo { content, hash })
}
/// Check integrity against the embedded digest. This gives no sender authentication.
pub fn verify_digest(input: &[u8], detached: Option<&[u8]>) -> Result<()> {
    digest_content(None, input, detached).map(|_| ())
}

/// Check the expected protocol family and return the digest-checked content.
pub fn verified_digest<'a>(
    expected: Family,
    input: &'a [u8],
    detached: Option<&'a [u8]>,
) -> Result<&'a [u8]> {
    digest_content(Some(expected), input, detached)
}
fn digest_content<'a>(
    expected: Option<Family>,
    input: &'a [u8],
    detached: Option<&'a [u8]>,
) -> Result<&'a [u8]> {
    let (f, k, body) = unwrap(input)?;
    if k != Kind::DigestedData || expected.is_some_and(|profile| profile != f) {
        return Err(Invalid);
    }
    let d = parse_digest(f, body)?;
    let content = resolve(d.content, detached)?;
    if d.hash != sm3::digest(content) {
        return Err(Authentication);
    }
    Ok(content)
}

pub mod signed;

/// Unverified content for callers inspecting a document. A detached message
/// returns None even when the external content is empty.
pub fn read_content(input: &[u8]) -> Result<Option<&[u8]>> {
    let (f, k, body) = unwrap(input)?;
    match k {
        Kind::SignedData => Ok(signed::SignedData::from_body(f, body)?.content),
        Kind::DigestedData => Ok(parse_digest(f, body)?.content),
        _ => Err(Invalid),
    }
}

pub mod envelope;

/// Check the wire structure, including the version, without performing trust
/// validation, decryption, signature verification or digest comparison.
pub fn inspect(input: &[u8]) -> Result<(Family, Kind, Option<u8>)> {
    let (f, k, body) = unwrap(input)?;
    match k {
        Kind::Data => {
            Reader::new(body).take(4)?;
            return Ok((f, k, None));
        }
        Kind::DigestedData => {
            parse_digest(f, body)?;
        }
        Kind::SignedData => {
            signed::SignedData::from_body(f, body)?;
        }
        Kind::KeyAgreementInfo => {
            agreement::AgreementInfo::from_body(f, body)?;
        }
        _ => envelope::validate(f, k, body)?,
    }
    Ok((f, k, Some(sequence(body)?.byte_int()?)))
}

/// Explicit compatibility entry point for unprotected Data and DigestedData.
/// The result is canonical DER. Digest verification is a separate operation.
pub fn parse_ber(input: &[u8]) -> Result<Vec<u8>> {
    let encoded = der::normalize_data_ber(input)?;
    let (family, kind, body) = unwrap(&encoded)?;
    match kind {
        Kind::Data => {
            Reader::new(body).take(4)?;
        }
        Kind::DigestedData => {
            parse_digest(family, body)?;
        }
        _ => return Err(Unsupported),
    }
    Ok(encoded)
}
