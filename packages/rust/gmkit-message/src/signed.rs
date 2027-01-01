//! Attached and detached SignedData. Verification requires an expected
//! identifier and independently authenticated public key for every signer.
use crate::{
    Error::{Authentication, Invalid, Limit},
    Family, Kind, Result, attrs, check_algorithm, check_sm3,
    der::{self, Reader, integer, octets, seq, set, tlv},
    encapsulate, encapsulated, identity, oid, resolve, sequence, sm3_algorithm, unwrap, wrap,
};
use gmkit::{
    sm2::{self, SignatureFormat},
    sm3, sm9,
};
use std::collections::BTreeSet;

/// The SM2 user ID binds the signature through ZA. The DER identifier locates
/// the certificate. The SM9 user ID is extracted from the DER Identifier.
#[derive(Clone, Copy)]
pub enum Signer<'a> {
    /// Legacy convenience. An empty ID requests the default SM2 identity.
    Sm2 {
        /// Signing key corresponding to the identified certificate.
        key: &'a sm2::PrivateKey,
        /// User ID bytes for ZA, at most 8191 bytes before encoding the bit length.
        id: &'a [u8],
        /// Complete DER `IssuerAndSerialNumber` for the signing certificate.
        identifier: &'a [u8],
    },
    /// No substitution, even when the supplied ID has length zero.
    Sm2Exact {
        /// Signing key corresponding to the identified certificate.
        key: &'a sm2::PrivateKey,
        /// User ID bytes for ZA, at most 8191 bytes before encoding the bit length.
        id: &'a [u8],
        /// Complete DER `IssuerAndSerialNumber` for the signing certificate.
        identifier: &'a [u8],
    },
    /// Sign under the SM9 identity carried in the message.
    Sm9 {
        /// User signing key checked against the supplied identity before signing.
        key: &'a sm9::SignUser,
        /// Complete DER `Identifier`, including the original `identityData` octets.
        identifier: &'a [u8],
    },
}
/// An expected signer and its independently resolved verification key.
/// The identifier must match the complete DER value in the message.
#[derive(Clone, Copy)]
pub enum Verifier<'a> {
    /// Legacy convenience. An empty ID requests the default SM2 identity.
    Sm2 {
        /// Public key obtained from the independently validated certificate.
        key: &'a sm2::PublicKey,
        /// User ID bytes for ZA, at most 8191 bytes before encoding the bit length.
        id: &'a [u8],
        /// Complete DER `IssuerAndSerialNumber` for the signing certificate.
        identifier: &'a [u8],
    },
    /// No substitution, even when the supplied ID has length zero.
    Sm2Exact {
        /// Public key obtained from the independently validated certificate.
        key: &'a sm2::PublicKey,
        /// User ID bytes for ZA, at most 8191 bytes before encoding the bit length.
        id: &'a [u8],
        /// Complete DER `IssuerAndSerialNumber` for the signing certificate.
        identifier: &'a [u8],
    },
    /// Verify an SM9 signature under the expected identity.
    Sm9 {
        /// Trusted signature master, which may contain only its public key.
        key: &'a sm9::SignMaster,
        /// Complete DER `Identifier` whose `identityData` supplies the SM9 user ID.
        identifier: &'a [u8],
    },
}
impl<'a> Signer<'a> {
    fn subject(self) -> (Family, &'a [u8]) {
        match self {
            Self::Sm2 { identifier, .. } | Self::Sm2Exact { identifier, .. } => {
                (Family::Sm2, identifier)
            }
            Self::Sm9 { identifier, .. } => (Family::Sm9, identifier),
        }
    }
    fn signature(self, input: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Sm2Exact { key, id, .. } => {
                Ok(octets(&key.sign_exact(input, id, SignatureFormat::Der)?)?)
            }
            Self::Sm2 { key, id, .. } => Ok(octets(&key.sign(input, id, SignatureFormat::Der)?)?),
            Self::Sm9 { key, identifier } => {
                if !key.matches_identity(identity::sm9_id(identifier)?)? {
                    return Err(Invalid);
                }
                let mut context = sm9::SignContext::new();
                context.update(input)?;
                Ok(context.sign(key)?)
            }
        }
    }
}

impl<'a> Verifier<'a> {
    fn subject(self) -> (Family, &'a [u8]) {
        match self {
            Self::Sm2 { identifier, .. } | Self::Sm2Exact { identifier, .. } => {
                (Family::Sm2, identifier)
            }
            Self::Sm9 { identifier, .. } => (Family::Sm9, identifier),
        }
    }
    fn check(self, input: &[u8], sig: &[u8]) -> Result<()> {
        let ok = match self {
            Self::Sm2Exact { key, id, .. } => {
                key.verify_exact(input, id, sig, SignatureFormat::Der)?
            }
            Self::Sm2 { key, id, .. } => key.verify(input, id, sig, SignatureFormat::Der)?,
            Self::Sm9 { key, identifier } => {
                let mut context = sm9::SignContext::new();
                context.update(input)?;
                context.verify(key, identity::sm9_id(identifier)?, sig)?
            }
        };
        if ok { Ok(()) } else { Err(Authentication) }
    }
}

fn signature_oid(f: Family) -> &'static [u8] {
    match f {
        Family::Sm2 => oid::SM2_SIGNATURE,
        Family::Sm9 => oid::SM9_SIGNATURE,
    }
}

fn signed_attributes(data: &[u8]) -> Result<Vec<u8>> {
    let values = set(&[&octets(&sm3::digest(data))?])?;
    Ok(set(&[&seq(&[attrs::MESSAGE_DIGEST, &values])?])?)
}

fn digest_attr(encoded: &[u8]) -> Result<&[u8]> {
    let mut fields = Reader::new(Reader::new(encoded).take(0x31)?);
    while !fields.is_empty() {
        let mut attr = sequence(fields.full(0x30)?)?;
        if attr.full(6)? == attrs::MESSAGE_DIGEST {
            let mut values = Reader::new(attr.take(0x31)?);
            let digest = values.take(4)?;
            values.finish()?;
            if digest.len() != 32 {
                return Err(Invalid);
            }
            return Ok(digest);
        }
    }
    Err(Invalid)
}

fn algorithms() -> Result<Vec<u8>> {
    Ok(set(&[&sm3_algorithm()?])?)
}

fn signer_set(
    f: Family,
    signers: &[Signer<'_>],
    input: &[u8],
    attributes: bool,
) -> Result<Vec<u8>> {
    if signers.is_empty() {
        return Err(Invalid);
    }
    if signers.len() > der::MAX_ITEMS {
        return Err(Limit);
    }
    let mut identifiers = BTreeSet::new();
    let mut budget = der::MAX_SIZE;
    let mut infos = Vec::with_capacity(signers.len());
    let attrs = attributes.then(|| signed_attributes(input)).transpose()?;
    let signed = attrs.as_deref().unwrap_or(input);
    let implicit = match &attrs {
        Some(a) => tlv(0xa0, &[Reader::new(a).take(0x31)?])?,
        None => vec![],
    };
    for &who in signers {
        let (family, id) = who.subject();
        if f != family || !identifiers.insert(id) {
            return Err(Invalid);
        }
        identity::validate(f, id)?;
        let info = seq(&[
            &integer(2)?,
            id,
            &sm3_algorithm()?,
            &implicit,
            &seq(&[signature_oid(f)])?,
            &who.signature(signed)?,
        ])?;
        budget = budget.checked_sub(info.len()).ok_or(Limit)?;
        infos.push(info);
    }
    Ok(set(&infos.iter().map(Vec::as_slice).collect::<Vec<_>>())?)
}

fn implicit_set(r: &mut Reader<'_>, tag: u8) -> Result<Vec<u8>> {
    let set = tlv(0x31, &[r.take(tag)?])?;
    attrs::validate(&set)?;
    Ok(set)
}

struct Info<'a> {
    identifier: &'a [u8],
    attributes: Option<Vec<u8>>,
    signature: &'a [u8],
}
impl<'a> Info<'a> {
    fn parse(f: Family, encoded: &'a [u8]) -> Result<Self> {
        let mut r = sequence(encoded)?;
        if r.byte_int()? != 2 {
            return Err(Invalid);
        }
        let identifier = r.full(0x30)?;
        identity::validate(f, identifier)?;
        check_sm3(r.full(0x30)?)?;
        let attributes = if r.next_is(0xa0) {
            let attrs = implicit_set(&mut r, 0xa0)?;
            digest_attr(&attrs)?;
            Some(attrs)
        } else {
            None
        };
        check_algorithm(r.full(0x30)?, &[signature_oid(f)])?;
        let signature = match f {
            Family::Sm2 => {
                let sig = r.take(4)?;
                sm2::signature_from_der(sig)?;
                sig
            }
            Family::Sm9 => {
                let sig = r.full(0x30)?;
                let mut s = sequence(sig)?;
                if s.take(4)?.len() != 32 {
                    return Err(Invalid);
                }
                sm9::kem_from_der(s.full(3)?)?;
                s.finish()?;
                sig
            }
        };
        if r.next_is(0xa1) {
            implicit_set(&mut r, 0xa1)?;
        }
        r.finish()?;
        Ok(Self {
            identifier,
            attributes,
            signature,
        })
    }
}

// Keep attached credentials opaque. No key is selected from untrusted input.
fn material(encoded: &[u8], tag: u8) -> Result<()> {
    let mut container = Reader::new(encoded);
    let mut items = Reader::new(container.take(tag)?);
    container.finish()?;
    if items.is_empty() {
        return Err(Invalid);
    }
    let mut last: &[u8] = &[];
    while !items.is_empty() {
        let item = items.full(0x30)?;
        if item < last || sequence(item)?.is_empty() {
            return Err(Invalid);
        }
        last = item
    }
    Ok(())
}

fn parse_signers(f: Family, signers: &[u8]) -> Result<Vec<Info<'_>>> {
    let mut outer = Reader::new(signers);
    let mut list = Reader::new(outer.take(0x31)?);
    outer.finish()?;
    if list.is_empty() {
        return Err(Invalid);
    }
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    while !list.is_empty() {
        let info = Info::parse(f, list.full(0x30)?)?;
        if !seen.insert(info.identifier) {
            return Err(Invalid);
        }
        result.push(info);
    }
    Ok(result)
}

fn check_metadata(
    digests: &[u8],
    credentials: Option<&[u8]>,
    revocations: Option<&[u8]>,
) -> Result<()> {
    let mut outer = Reader::new(digests);
    let mut d = Reader::new(outer.take(0x31)?);
    outer.finish()?;
    check_sm3(d.full(0x30)?)?;
    d.finish()?;
    if let Some(items) = credentials {
        material(items, 0xa0)?;
    }
    if let Some(items) = revocations {
        material(items, 0xa1)?;
    }
    Ok(())
}
pub(crate) fn validate_parts(
    f: Family,
    digests: &[u8],
    credentials: Option<&[u8]>,
    revocations: Option<&[u8]>,
    signers: &[u8],
) -> Result<()> {
    check_metadata(digests, credentials, revocations)?;
    parse_signers(f, signers)?;
    Ok(())
}

/// Optional certificate/parameter and revocation fields are exposed as
/// untrusted IMPLICIT TLVs for an independent validation policy.
pub struct SignedData<'a> {
    /// Protocol selected by the outer content type OID.
    pub family: Family,
    /// Embedded bytes, including an empty slice for an attached empty value.
    /// Detached messages have `None` even after external content is verified.
    pub content: Option<&'a [u8]>,
    /// Complete optional `[0]` IMPLICIT field for certificates or public parameters.
    pub credentials: Option<&'a [u8]>,
    /// Complete optional `[1]` IMPLICIT field for revocation material.
    pub revocations: Option<&'a [u8]>,
    infos: Vec<Info<'a>>,
}
impl<'a> SignedData<'a> {
    /// Parse one complete DER `ContentInfo` and check the signed structure.
    /// The caller must separately verify signatures and credential trust.
    pub fn parse(input: &'a [u8]) -> Result<Self> {
        let (f, k, body) = unwrap(input)?;
        if k != Kind::SignedData {
            return Err(Invalid);
        }
        Self::from_body(f, body)
    }
    pub(crate) fn from_body(f: Family, body: &'a [u8]) -> Result<Self> {
        let mut r = sequence(body)?;
        if Some(r.byte_int()?) != f.version(Kind::SignedData) {
            return Err(Invalid);
        }
        let digests = r.full(0x31)?;
        let content = encapsulated(f, r.full(0x30)?)?;
        let credentials = r.next_is(0xa0).then(|| r.full(0xa0)).transpose()?;
        let revocations = r.next_is(0xa1).then(|| r.full(0xa1)).transpose()?;
        check_metadata(digests, credentials, revocations)?;
        let infos = parse_signers(f, r.full(0x31)?)?;
        r.finish()?;
        Ok(Self {
            family: f,
            content,
            credentials,
            revocations,
            infos,
        })
    }
    /// Return the claimed DER identifiers in encoded `SignerInfo` order.
    pub fn identifiers(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.infos.iter().map(|i| i.identifier)
    }
}

// Check caller inputs before signed envelopes collapse decryption and verification errors.
fn validate_verifiers(verifiers: &[Verifier<'_>]) -> Result<()> {
    for &verifier in verifiers {
        let (family, identifier) = verifier.subject();
        identity::validate(family, identifier)?;
        if let Verifier::Sm2 { id, .. } | Verifier::Sm2Exact { id, .. } = verifier
            && id.len() > u16::MAX as usize / 8
        {
            return Err(Invalid);
        }
    }
    Ok(())
}

fn verify_all(
    f: Family,
    infos: &[Info<'_>],
    verifiers: &[Verifier<'_>],
    content: &[u8],
) -> Result<()> {
    if verifiers.len() != infos.len() {
        return Err(Authentication);
    }
    // Signers may mix plain content and distinct signed attribute sets.
    // Only the content digest is shared, and only within this verification.
    let mut digest = None;
    for signer in infos {
        let verifier = verifiers
            .iter()
            .find(|v| v.subject() == (f, signer.identifier))
            .ok_or(Authentication)?;
        let target = if let Some(fields) = &signer.attributes {
            let expected = digest.get_or_insert_with(|| sm3::digest(content));
            if digest_attr(fields)? != expected.as_slice() {
                return Err(Authentication);
            }
            fields.as_slice()
        } else {
            content
        };
        verifier.check(target, signer.signature)?;
    }
    Ok(())
}

/// Create DER `SignedData` for one or more distinct signers in one family.
///
/// `detached` omits the content from the message. With `attributes` enabled,
/// each signer signs the DER attribute set containing the SM3 content digest.
/// Otherwise each signer signs the original content bytes.
pub fn sign(
    signers: &[Signer<'_>],
    msg: &[u8],
    detached: bool,
    attributes: bool,
) -> Result<Vec<u8>> {
    let f = signers.first().ok_or(Invalid)?.subject().0;
    let body = seq(&[
        &integer(f.version(Kind::SignedData).ok_or(Invalid)?)?,
        &algorithms()?,
        &encapsulate(f, msg, detached)?,
        &signer_set(f, signers, msg, attributes)?,
    ])?;
    wrap(f, Kind::SignedData, &body)
}
/// Verify the exact set of expected signers and borrow the verified content.
///
/// Supply `None` for embedded content or `Some(bytes)` for detached content,
/// including `Some(&[])` for a detached empty message. Malformed caller
/// identifiers are input errors. Missing or unexpected signers and signature
/// mismatches yield [crate::Error::Authentication].
/// Validate public keys independently. Use [verify_with_policy] to also
/// evaluate the application's credential policy.
pub fn verify<'a>(
    verifiers: &[Verifier<'_>],
    input: &'a [u8],
    detached: Option<&'a [u8]>,
) -> Result<&'a [u8]> {
    let doc = SignedData::parse(input)?;
    validate_verifiers(verifiers)?;
    let content = resolve(doc.content, detached)?;
    verify_all(doc.family, &doc.infos, verifiers, content)?;
    Ok(content)
}
/// Decision for a well-formed SignedData. Only [VerificationResult::Trusted]
/// means that both the expected signatures and the caller's policy passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum VerificationResult {
    /// A signature or the expected signer set failed verification. Policy did not run.
    InvalidSignature,
    /// Every signature passed, then the application's policy rejected the message.
    Untrusted,
    /// Both signature verification and the application's policy succeeded.
    Trusted,
}

/// Use the same content rules as [verify], then ask the application to validate
/// trust, validity and revocation. A malformed message remains an error.
/// The policy must use independent trust anchors. Attached material can be
/// replaced without altering any signature.
pub fn verify_with_policy(
    verifiers: &[Verifier<'_>],
    input: &[u8],
    detached: Option<&[u8]>,
    policy: impl FnOnce(&SignedData<'_>) -> bool,
) -> Result<VerificationResult> {
    let doc = SignedData::parse(input)?;
    validate_verifiers(verifiers)?;
    let content = resolve(doc.content, detached)?;
    match verify_all(doc.family, &doc.infos, verifiers, content) {
        Err(Authentication) => Ok(VerificationResult::InvalidSignature),
        Err(error) => Err(error),
        Ok(()) if policy(&doc) => Ok(VerificationResult::Trusted),
        Ok(()) => Ok(VerificationResult::Untrusted),
    }
}

/// Replace both optional, unsigned material sets in SignedData or
/// SignedAndEnvelopedData, preserving all signed bytes and signer infos.
/// Each argument is a complete IMPLICIT DER field (`[0]` for certificates
/// or SM9 parameters, `[1]` for revocations). None removes that field.
/// This checks the containers only. Issuer trust and revocation checks
/// remain the application's responsibility.
pub fn with_materials(
    input: &[u8],
    credentials: Option<&[u8]>,
    revocations: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let (family, kind, body) = unwrap(input)?;
    for (set, tag) in [(credentials, 0xa0), (revocations, 0xa1)] {
        if let Some(bytes) = set {
            der::validate(bytes)?;
            material(bytes, tag)?;
        }
    }
    // Both schemas end with credentials?, revocations?, signerInfos.
    // Preserve the preceding fields verbatim, including algorithm parameters.
    let prefix = match kind {
        Kind::SignedData => {
            SignedData::from_body(family, body)?;
            3
        }
        Kind::SignedAndEnvelopedData => {
            envelope::validate(family, kind, body)?;
            4
        }
        _ => return Err(Invalid),
    };
    let mut reader = sequence(body)?;
    let mut fields = Vec::with_capacity(prefix + 3);
    for _ in 0..prefix {
        fields.push(reader.any()?);
    }
    for tag in [0xa0, 0xa1] {
        if reader.next_is(tag) {
            reader.take(tag)?;
        }
    }
    fields.extend(credentials);
    fields.extend(revocations);
    fields.push(reader.full(0x31)?);
    reader.finish()?;
    wrap(family, kind, &seq(&fields)?)
}

/// Single-signer [sign] using [Signer::Sm2]. An empty `id` selects the
/// standard default. For an explicit zero-length ID use [Signer::Sm2Exact].
pub fn sign_sm2(
    key: &sm2::PrivateKey,
    id: &[u8],
    identifier: &[u8],
    msg: &[u8],
    detached: bool,
    attributes: bool,
) -> Result<Vec<u8>> {
    sign(
        &[Signer::Sm2 {
            key,
            id,
            identifier,
        }],
        msg,
        detached,
        attributes,
    )
}
/// Single-signer [sign] using [Signer::Sm9]. The user key must match the
/// `identityData` inside the complete DER `identifier`.
pub fn sign_sm9(
    key: &sm9::SignUser,
    identifier: &[u8],
    msg: &[u8],
    detached: bool,
    attributes: bool,
) -> Result<Vec<u8>> {
    sign(
        &[Signer::Sm9 { key, identifier }],
        msg,
        detached,
        attributes,
    )
}
/// Require a single SM2 signer using [verify] and [Verifier::Sm2].
/// An empty `id` selects the standard default. Supply `None` for embedded content.
pub fn verify_sm2(
    key: &sm2::PublicKey,
    id: &[u8],
    identifier: &[u8],
    input: &[u8],
    detached: Option<&[u8]>,
) -> Result<()> {
    verify(
        &[Verifier::Sm2 {
            key,
            id,
            identifier,
        }],
        input,
        detached,
    )
    .map(|_| ())
}
/// Require a single SM9 signer using [verify] and [Verifier::Sm9].
/// Supply the full DER `identifier` and use `None` for embedded content.
pub fn verify_sm9(
    key: &sm9::SignMaster,
    identifier: &[u8],
    input: &[u8],
    detached: Option<&[u8]>,
) -> Result<()> {
    verify(&[Verifier::Sm9 { key, identifier }], input, detached).map(|_| ())
}

use crate::envelope::{self, Receiver, Recipient, SignedParts};
use zeroize::Zeroizing;

/// Create a signed envelope with signers and recipients from the same family.
/// Version 1 signs the plaintext. GB/T 47471 v2 signs the encoded recipient
/// set and encrypted content info, in that order. The `attributes` option
/// applies the [sign] attribute rules to the selected signing input.
pub fn sign_and_seal(
    signers: &[Signer<'_>],
    recipients: &[Recipient<'_>],
    version: u8,
    plaintext: &[u8],
    attributes: bool,
) -> Result<Vec<u8>> {
    let f = signers.first().ok_or(Invalid)?.subject().0;
    let sealed = envelope::seal(f, recipients, plaintext)?;
    let parts = SignedParts::prepare(f, version, &sealed)?;
    let input = parts.signing_input(plaintext)?;
    parts.finish(
        &algorithms()?,
        None,
        None,
        &signer_set(f, signers, &input, attributes)?,
    )
}

/// Require the protocol version selected by the caller. With v2, verify the
/// signature before decrypting. Only verified plaintext leaves this function.
pub fn open_signed(
    verifiers: &[Verifier<'_>],
    receiver: Receiver<'_>,
    expected_version: u8,
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let parts = SignedParts::parse(input)?;
    validate_verifiers(verifiers)?;
    receiver.validate()?;
    if parts.version != expected_version {
        return Err(Authentication);
    }
    let infos = parse_signers(parts.family, parts.signers)?;
    if parts.version == 2 {
        verify_all(parts.family, &infos, verifiers, &parts.signing_input(&[])?)?;
        parts.decrypt(receiver).map_err(|_| Authentication)
    } else {
        let content = parts.decrypt(receiver).map_err(|_| Authentication)?;
        verify_all(parts.family, &infos, verifiers, &content).map_err(|_| Authentication)?;
        Ok(content)
    }
}

/// Unverified, borrowed wire fields for independent trust processing.
/// These fields cannot change the expected signer set used by [open_signed].
pub struct SignedEnvelopeInfo<'a> {
    /// Protocol selected by the outer content type OID.
    pub family: Family,
    /// Version 1 for SM2, or 1 or 2 for SM9. Compare with an external expectation.
    pub version: u8,
    /// Complete DER `SET OF AlgorithmIdentifier` for the message digests.
    pub digest_algorithms: &'a [u8],
    /// Complete optional `[0]` IMPLICIT field for certificates or public parameters.
    pub credentials: Option<&'a [u8]>,
    /// Complete optional `[1]` IMPLICIT field for revocation material.
    pub revocations: Option<&'a [u8]>,
    /// Complete DER `SET OF SignerInfo`, including the claimed signing identities.
    pub signers: &'a [u8],
}
impl<'a> SignedEnvelopeInfo<'a> {
    /// Parse one complete DER `ContentInfo` and check the signed structure.
    /// The caller must separately verify signatures and credential trust.
    pub fn parse(input: &'a [u8]) -> Result<Self> {
        let parts = SignedParts::parse(input)?;
        Ok(Self {
            family: parts.family,
            version: parts.version,
            digest_algorithms: parts.digests,
            credentials: parts.credentials,
            revocations: parts.revocations,
            signers: parts.signers,
        })
    }
}
