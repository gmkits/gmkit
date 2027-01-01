//! RecipientInfo (table 6 in both standards). Only the public KEM point is
//! transported. SM9KeyPackage also contains the secret and is never accepted.

use gmkit::{sm2, sm4, sm9};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

use crate::{Error, Family, Result, der, identity, oid};

/// A recipient identifier is a complete IssuerAndSerialNumber (SM2) or
/// Identifier (SM9) DER value. Resolve and validate the key before sealing.
#[derive(Clone, Copy)]
pub enum Recipient<'a> {
    /// Encrypt the message's content key with an SM2 public key.
    Sm2 {
        /// DER `IssuerAndSerialNumber` from the recipient's certificate.
        identifier: &'a [u8],
        /// Trusted public key for that certificate.
        public: &'a sm2::PublicKey,
    },
    /// Wrap the same fresh content key separately for each SM9 IBE recipient.
    Sm9Ibe {
        /// Complete DER `Identifier` whose `identityData` is used for IBE.
        identifier: &'a [u8],
        /// Trusted encryption master, which may contain only its public key.
        master: &'a sm9::EncMaster,
    },
    /// Derive the content key directly with KEM. Only one recipient is allowed.
    Sm9Kem {
        /// Complete DER `Identifier` whose `identityData` is used for encapsulation.
        identifier: &'a [u8],
        /// Trusted encryption master, which may contain only its public key.
        master: &'a sm9::EncMaster,
    },
}

/// The expected full identifier and the corresponding decryption key.
#[derive(Clone, Copy)]
pub enum Receiver<'a> {
    /// Select the matching SM2 recipient and unwrap its content key.
    Sm2 {
        /// Expected DER `IssuerAndSerialNumber`.
        identifier: &'a [u8],
        /// Private key corresponding to the identified certificate.
        private: &'a sm2::PrivateKey,
    },
    /// Select the matching SM9 recipient for IBE decryption or KEM decapsulation.
    Sm9 {
        /// Expected full DER `Identifier`, including all optional fields.
        identifier: &'a [u8],
        /// User decryption key issued for the original `identityData` octets.
        user: &'a sm9::EncUser,
    },
}

impl Receiver<'_> {
    pub(crate) fn validate(self) -> Result<()> {
        match self {
            Self::Sm2 { identifier, .. } => identity::validate(Family::Sm2, identifier),
            Self::Sm9 { identifier, .. } => identity::validate(Family::Sm9, identifier),
        }
    }
}

#[derive(Clone, Copy)]
enum Transport {
    Sm2,
    Ibe,
    Kem,
}

impl Transport {
    fn oid(self) -> &'static [u8] {
        match self {
            Self::Sm2 => oid::SM2_ENCRYPTION,
            Self::Ibe => oid::SM9_XOR,
            Self::Kem => oid::SM9_KEM,
        }
    }
}

fn version(family: Family) -> u8 {
    match family {
        Family::Sm2 => 1,
        Family::Sm9 => 2,
    }
}

fn check_identifier<'a>(
    family: Family,
    identifier: &'a [u8],
    seen: &mut BTreeSet<&'a [u8]>,
) -> Result<()> {
    if seen.len() >= der::MAX_ITEMS {
        return Err(Error::Limit);
    }
    identity::validate(family, identifier)?;
    if !seen.insert(identifier) {
        return Err(Error::Invalid);
    }
    Ok(())
}

struct Info<'a> {
    identifier: &'a [u8],
    transport: Transport,
    wrapped: &'a [u8],
}

impl Info<'_> {
    fn encode(&self, family: Family) -> Result<Vec<u8>> {
        let algorithm = der::seq(&[self.transport.oid()])?;
        let version = der::integer(version(family))?;
        // SM2 wraps a full SM2Cipher DER in an OCTET STRING. SM9 emits
        // the CHOICE value (SM9Cipher or SM9KeyBlob1) without a wrapper.
        let encoded;
        let wrapped = if matches!(self.transport, Transport::Sm2) {
            encoded = der::octets(self.wrapped)?;
            encoded.as_slice()
        } else {
            self.wrapped
        };
        Ok(der::seq(&[&version, self.identifier, &algorithm, wrapped])?)
    }
}

pub(super) struct SealedKey {
    pub infos: Vec<u8>,
    pub key: Zeroizing<Vec<u8>>,
}

pub(super) fn seal(family: Family, recipients: &[Recipient<'_>]) -> Result<SealedKey> {
    if recipients.is_empty() {
        return Err(Error::Invalid);
    }
    if recipients.len() > der::MAX_ITEMS {
        return Err(Error::Limit);
    }
    // Check the whole list before sampling randomness or doing key operations.
    let mut seen = BTreeSet::new();
    let mut budget = der::MAX_SIZE;
    for recipient in recipients {
        let identifier = match (family, *recipient) {
            (Family::Sm2, Recipient::Sm2 { identifier, .. })
            | (Family::Sm9, Recipient::Sm9Ibe { identifier, .. }) => identifier,
            (Family::Sm9, Recipient::Sm9Kem { identifier, .. }) if recipients.len() == 1 => {
                identifier
            }
            _ => return Err(Error::Invalid),
        };
        budget = budget.checked_sub(identifier.len()).ok_or(Error::Limit)?;
        check_identifier(family, identifier, &mut seen)?;
    }
    if let [Recipient::Sm9Kem { identifier, master }] = recipients {
        let kem = master.encapsulate(identity::sm9_id(identifier)?, sm4::KEY_SIZE, false)?;
        let wrapped = sm9::kem_to_der(&kem.ciphertext)?;
        let info = Info {
            identifier,
            transport: Transport::Kem,
            wrapped: &wrapped,
        }
        .encode(family)?;
        return Ok(SealedKey {
            infos: der::set(&[&info])?,
            key: kem.secret,
        });
    }
    let key = Zeroizing::new(sm4::generate_key()?.to_vec());
    let mut infos = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let (identifier, transport, wrapped) = match *recipient {
            Recipient::Sm2 { identifier, public } => {
                let mode = sm2::CipherMode::C1C3C2;
                let encrypted = public.encrypt(&key, mode)?;
                let wrapped = sm2::ciphertext_to_der(&encrypted, mode)?;
                (identifier, Transport::Sm2, wrapped)
            }
            Recipient::Sm9Ibe { identifier, master } => {
                let wrapped = master.encrypt(
                    identity::sm9_id(identifier)?,
                    &key,
                    sm9::EncryptOptions::default(),
                )?;
                (identifier, Transport::Ibe, wrapped)
            }
            Recipient::Sm9Kem { .. } => return Err(Error::Invalid),
        };
        infos.push(
            Info {
                identifier,
                transport,
                wrapped: &wrapped,
            }
            .encode(family)?,
        );
    }
    let refs = infos.iter().map(Vec::as_slice).collect::<Vec<_>>();
    Ok(SealedKey {
        infos: der::set(&refs)?,
        key,
    })
}

// The sequence is part of the outer message, without an OCTET STRING wrapper.
pub(super) fn validate_ibe(cipher: &[u8], wrapping_key: bool) -> Result<()> {
    let mut seq = crate::sequence(cipher)?;
    if seq.byte_int()? != 0 {
        return Err(Error::Invalid);
    }
    sm9::kem_from_der(seq.full(3)?).map_err(|_| Error::Invalid)?;
    let check = seq.take(4)?;
    let ciphertext = seq.take(4)?;
    seq.finish()?;
    if check.len() != 32
        || ciphertext.is_empty()
        || ciphertext.len() > sm9::MAX_SINGLE_IBE_PLAINTEXT_BYTES
        || (wrapping_key && ciphertext.len() != sm4::KEY_SIZE)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

impl<'a> Info<'a> {
    fn parse(family: Family, body: &'a [u8], seen: &mut BTreeSet<&'a [u8]>) -> Result<Self> {
        let mut reader = der::Reader::new(body);
        if reader.byte_int()? != version(family) {
            return Err(Error::Invalid);
        }
        let identifier = reader.full(0x30)?;
        check_identifier(family, identifier, seen)?;
        let mut algorithm = der::Reader::new(reader.take(0x30)?);
        let id = algorithm.full(6)?;
        let (transport, wrapped) = match family {
            Family::Sm2 if id == oid::SM2_ENCRYPTION => {
                // GB/T 35275 A.2 uses an explicit NULL in AlgorithmIdentifier.
                if algorithm.next_is(5) && !algorithm.take(5)?.is_empty() {
                    return Err(Error::Invalid);
                }
                let wrapped = reader.take(4)?;
                // Two positive 32-byte coordinates (with possible sign
                // padding), a 32-byte digest and a 16-byte content key.
                if wrapped.len() > 124 {
                    return Err(Error::Invalid);
                }
                let raw = sm2::ciphertext_from_der(wrapped, sm2::CipherMode::C1C3C2)
                    .map_err(|_| Error::Invalid)?;
                if raw.len() != 65 + 32 + sm4::KEY_SIZE {
                    return Err(Error::Invalid);
                }
                (Transport::Sm2, wrapped)
            }
            Family::Sm9 if id == oid::SM9_KEM => {
                let wrapped = reader.full(3)?;
                sm9::kem_from_der(wrapped).map_err(|_| Error::Invalid)?;
                (Transport::Kem, wrapped)
            }
            Family::Sm9 if id == oid::SM9_XOR => {
                let wrapped = reader.full(0x30)?;
                validate_ibe(wrapped, true)?;
                (Transport::Ibe, wrapped)
            }
            _ => return Err(Error::Unsupported),
        };
        algorithm.finish()?;
        reader.finish()?;
        Ok(Self {
            identifier,
            transport,
            wrapped,
        })
    }
}

pub(super) struct Recipients<'a>(Vec<Info<'a>>);

impl<'a> Recipients<'a> {
    pub fn parse(family: Family, tlv: &'a [u8]) -> Result<Self> {
        let mut outer = der::Reader::new(tlv);
        let mut set = der::Reader::new(outer.take(0x31)?);
        outer.finish()?;
        let mut seen = BTreeSet::new();
        let mut infos = vec![];
        while !set.is_empty() {
            let info = Info::parse(family, set.take(0x30)?, &mut seen)?;
            if matches!(info.transport, Transport::Kem) && (!infos.is_empty() || !set.is_empty()) {
                return Err(Error::Invalid);
            }
            infos.push(info);
        }
        if infos.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Self(infos))
    }

    pub fn recover(
        &self,
        receiver: Receiver<'_>,
        cipher: super::Cipher<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let target = match receiver {
            Receiver::Sm2 { identifier, .. } | Receiver::Sm9 { identifier, .. } => identifier,
        };
        let info = self
            .0
            .iter()
            .find(|i| i.identifier == target)
            .ok_or(Error::Authentication)?;
        let key = match (receiver, info.transport) {
            (Receiver::Sm2 { private, .. }, Transport::Sm2) => private
                .decrypt(info.wrapped, sm2::CipherMode::C1C3C2)
                .map_err(|_| Error::Authentication)?,
            (Receiver::Sm9 { user, .. }, Transport::Kem) => {
                let id = identity::sm9_id(target)?;
                // Direct KEM has no key-confirmation tag. With CBC, enforce
                // the imported user's identity instead of relying on padding.
                if cipher.tag_len().is_none() && !user.matches_identity(id)? {
                    return Err(Error::Authentication);
                }
                let raw = sm9::kem_from_der(info.wrapped)?;
                user.decapsulate(id, &raw, sm4::KEY_SIZE)
                    .map_err(|_| Error::Authentication)?
            }
            (Receiver::Sm9 { user, .. }, Transport::Ibe) => {
                let key = user
                    .decrypt(
                        identity::sm9_id(target)?,
                        info.wrapped,
                        sm9::DecryptOptions::default(),
                    )
                    .map_err(|_| Error::Authentication)?;
                Zeroizing::new(key)
            }
            _ => return Err(Error::Authentication),
        };
        if key.len() != sm4::KEY_SIZE {
            return Err(Error::Authentication);
        }
        Ok(key)
    }
}
