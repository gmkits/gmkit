//! Preserve the exact DER input for version 2, including the SET and SEQUENCE
//! headers. Bytewise order is checked by ContentInfo when parsing the wrapper.

use std::borrow::Cow;
use zeroize::Zeroizing;

use super::{Cipher, EncryptedContentInfo, Receiver, recipient::Recipients};
use crate::{Error, Family, Kind, Result, der, sequence, signed, unwrap, wrap};

pub(crate) struct SignedParts<'a> {
    pub family: Family,
    pub version: u8,
    pub digests: &'a [u8],
    pub credentials: Option<&'a [u8]>,
    pub revocations: Option<&'a [u8]>,
    pub signers: &'a [u8],
    infos: &'a [u8],
    encrypted: &'a [u8],
    recipients: Recipients<'a>,
    content: EncryptedContentInfo<'a>,
}

impl<'a> SignedParts<'a> {
    fn new(family: Family, version: u8, infos: &'a [u8], encrypted: &'a [u8]) -> Result<Self> {
        if version != 1 && !(version == 2 && family == Family::Sm9) {
            return Err(Error::Invalid);
        }
        let recipients = Recipients::parse(family, infos)?;
        let content = EncryptedContentInfo::from_der(family, encrypted)?;
        if !matches!(content.cipher, Cipher::Sm4Cbc { .. }) {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            family,
            version,
            infos,
            encrypted,
            recipients,
            content,
            digests: &[],
            credentials: None,
            revocations: None,
            signers: &[],
        })
    }

    /// Extract only the encrypted fields of a freshly sealed EnvelopedData.
    pub fn prepare(family: Family, version: u8, sealed: &'a [u8]) -> Result<Self> {
        let (actual, kind, body) = unwrap(sealed)?;
        if actual != family || kind != Kind::EnvelopedData {
            return Err(Error::Invalid);
        }
        let mut fields = sequence(body)?;
        if fields.byte_int()? != 2 {
            return Err(Error::Invalid);
        }
        let infos = fields.full(0x31)?;
        let encrypted = fields.full(0x30)?;
        fields.finish()?;
        Self::new(family, version, infos, encrypted)
    }

    pub fn parse(input: &'a [u8]) -> Result<Self> {
        let (family, kind, body) = unwrap(input)?;
        if kind != Kind::SignedAndEnvelopedData {
            return Err(Error::Invalid);
        }
        Self::parse_body(family, body)
    }

    pub(super) fn parse_body(family: Family, body: &'a [u8]) -> Result<Self> {
        let mut fields = sequence(body)?;
        let version = fields.byte_int()?;
        let infos = fields.full(0x31)?;
        let digests = fields.full(0x31)?;
        let encrypted = fields.full(0x30)?;
        let credentials = fields
            .next_is(0xa0)
            .then(|| fields.full(0xa0))
            .transpose()?;
        let revocations = fields
            .next_is(0xa1)
            .then(|| fields.full(0xa1))
            .transpose()?;
        let signers = fields.full(0x31)?;
        fields.finish()?;
        signed::validate_parts(family, digests, credentials, revocations, signers)?;
        Ok(Self {
            digests,
            credentials,
            revocations,
            signers,
            ..Self::new(family, version, infos, encrypted)?
        })
    }

    pub fn finish(
        &self,
        digests: &[u8],
        credentials: Option<&[u8]>,
        revocations: Option<&[u8]>,
        signers: &[u8],
    ) -> Result<Vec<u8>> {
        signed::validate_parts(self.family, digests, credentials, revocations, signers)?;
        let body = der::seq(&[
            &der::integer(self.version)?,
            self.infos,
            digests,
            self.encrypted,
            credentials.unwrap_or_default(),
            revocations.unwrap_or_default(),
            signers,
        ])?;
        wrap(self.family, Kind::SignedAndEnvelopedData, &body)
    }

    pub fn signing_input<'p>(&self, plaintext: &'p [u8]) -> Result<Cow<'p, [u8]>> {
        match self.version {
            1 => Ok(Cow::Borrowed(plaintext)),
            2 => Ok(Cow::Owned([self.infos, self.encrypted].concat())),
            _ => Err(Error::Invalid),
        }
    }

    pub fn decrypt(&self, key: Receiver<'_>) -> Result<Zeroizing<Vec<u8>>> {
        let secret = self.recipients.recover(key, self.content.cipher)?;
        self.content.decrypt_sm4(&secret, None, &[])
    }
}
