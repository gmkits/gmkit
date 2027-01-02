//! GB/T 35275 and GB/T 47471 envelopes and encrypted data.
//!
//! Prefer [seal_auth] and [open_auth]. Ordinary EnvelopedData, signed
//! envelopes and symmetric EncryptedData use CBC with PKCS#7. CBC alone
//! provides no integrity; only use it when the protocol requires it and
//! authenticates the message separately.

mod content;
mod recipient;
mod signed_parts;

pub use content::{Cipher, EncryptedContentInfo};
pub use recipient::{Receiver, Recipient};
pub(crate) use signed_parts::SignedParts;

use crate::{Error, Family, Kind, Result, attrs, der, identity, unwrap, wrap};
use gmkit::{sm4, sm9};
use zeroize::Zeroizing;

fn check_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > der::MAX_SIZE {
        return Err(Error::Limit);
    }
    Ok(())
}

fn encode_attrs(tag: u8, attrs: Option<&[u8]>) -> Result<Vec<u8>> {
    let Some(set) = attrs else {
        return Ok(Vec::new());
    };
    attrs::validate(set)?;
    let mut reader = der::Reader::new(set);
    let contents = reader.take(0x31)?;
    reader.finish()?;
    Ok(der::tlv(tag, &[contents])?)
}

fn read_attrs(reader: &mut der::Reader<'_>, tag: u8) -> Result<Option<Vec<u8>>> {
    if !reader.next_is(tag) {
        return Ok(None);
    }
    let set = der::tlv(0x31, &[reader.take(tag)?])?;
    attrs::validate(&set)?;
    Ok(Some(set))
}

/// Borrowed DER envelope view. Attribute fields contain full, sorted SET OFs
/// with their universal tag restored. No attribute is trusted merely by parsing.
/// SignedAndEnvelopedData is handled by the signature APIs separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// EnvelopedData, AuthEnvelopedData or EncryptedData.
    pub kind: Kind,
    /// Complete DER SET OF RecipientInfo, absent only in EncryptedData.
    pub recipients: Option<&'a [u8]>,
    /// Content type, encryption parameters and any attached ciphertext.
    pub content: EncryptedContentInfo<'a>,
    /// Optional DER `SET OF Attribute` used as authenticated additional data.
    pub auth_attrs: Option<Vec<u8>>,
    /// Separate authentication tag, present only for AuthEnvelopedData.
    pub mac: Option<&'a [u8]>,
    /// unprotectedAttrs or unauthAttrs, never included in the AAD.
    pub unprotected_attrs: Option<Vec<u8>>,
}

impl<'a> Envelope<'a> {
    /// Perform structural validation of the complete ContentInfo. This does
    /// not decrypt the content or verify an authentication tag.
    pub fn from_der(input: &'a [u8]) -> Result<Self> {
        let (family, kind, body) = unwrap(input)?;
        Ok(Self::parse(family, kind, body)?.0)
    }

    fn parse(
        family: Family,
        kind: Kind,
        body: &'a [u8],
    ) -> Result<(Self, Option<recipient::Recipients<'a>>)> {
        let mut reader = crate::sequence(body)?;
        let version = reader.byte_int()?;
        if version != envelope_version(family, kind)? {
            return Err(Error::Invalid);
        }
        let recipients = if kind == Kind::EncryptedData {
            None
        } else {
            Some(reader.full(0x31)?)
        };
        let content = EncryptedContentInfo::from_der(family, reader.full(0x30)?)?;
        let (auth_attrs, mac) = if kind == Kind::AuthEnvelopedData {
            (read_attrs(&mut reader, 0xa0)?, Some(reader.take(4)?))
        } else {
            (None, None)
        };
        let unprotected_attrs = read_attrs(&mut reader, 0xa1)?;
        reader.finish()?;
        let envelope = Self {
            kind,
            recipients,
            content,
            auth_attrs,
            mac,
            unprotected_attrs,
        };
        let keys = envelope.check()?;
        Ok((envelope, keys))
    }

    fn check(&self) -> Result<Option<recipient::Recipients<'a>>> {
        let cipher = self.content.cipher;
        if self.kind == Kind::AuthEnvelopedData {
            let len = cipher.tag_len().ok_or(Error::Invalid)?;
            if self.mac.map(<[u8]>::len) != Some(usize::from(len)) {
                return Err(Error::Invalid);
            }
        } else if self.mac.is_some() || self.auth_attrs.is_some() || cipher.tag_len().is_some() {
            return Err(Error::Invalid);
        }
        if self.kind == Kind::EncryptedData {
            if self.recipients.is_some() {
                return Err(Error::Invalid);
            }
            return Ok(None);
        }
        if matches!(cipher, Cipher::Sm9Xor)
            || (self.kind == Kind::EnvelopedData
                && !matches!(
                    self.content.content_type,
                    Kind::Data | Kind::SignedData | Kind::DigestedData
                ))
        {
            return Err(Error::Invalid);
        }
        let recipients = self.recipients.ok_or(Error::Invalid)?;
        der::validate(recipients)?;
        Ok(Some(recipient::Recipients::parse(
            self.content.family,
            recipients,
        )?))
    }

    /// Encode an existing envelope. Changing authenticated fields requires
    /// computing a fresh tag with a fresh nonce; this method does neither.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        self.check()?;
        let family = self.content.family;
        let version = der::integer(envelope_version(family, self.kind)?)?;
        let content = self.content.to_der()?;
        let auth = encode_attrs(0xa0, self.auth_attrs.as_deref())?;
        let mac = self.mac.map(der::octets).transpose()?.unwrap_or_default();
        let unprotected = encode_attrs(0xa1, self.unprotected_attrs.as_deref())?;
        let body = der::seq(&[
            &version,
            self.recipients.unwrap_or_default(),
            &content,
            &auth,
            &mac,
            &unprotected,
        ])?;
        wrap(family, self.kind, &body)
    }
}

fn envelope_version(family: Family, kind: Kind) -> Result<u8> {
    match kind {
        Kind::EnvelopedData | Kind::EncryptedData | Kind::AuthEnvelopedData => {
            family.version(kind).ok_or(Error::Invalid)
        }
        _ => Err(Error::Invalid),
    }
}

/// Check the inner DER value, excluding the ContentInfo wrapper.
pub fn validate(family: Family, kind: Kind, body: &[u8]) -> Result<()> {
    der::validate(body)?;
    if kind == Kind::SignedAndEnvelopedData {
        SignedParts::parse_body(family, body)?;
    } else {
        Envelope::parse(family, kind, body)?;
    }
    Ok(())
}

/// Authenticated SM4 mode to use or require.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthMode {
    /// SM4-GCM, the default authenticated mode.
    #[default]
    Gcm,
    /// SM4-CCM, with a length limit determined by the nonce size.
    Ccm,
}

/// On reception, the mode, tag length and authenticated attributes must
/// match the caller's expectations. Attribute bytes are canonical DER SET OF.
#[derive(Clone, Copy, Debug)]
pub struct AuthOptions<'a> {
    /// Mode to use for sealing or require when opening.
    pub mode: AuthMode,
    /// Tag size in bytes. GCM permits 12–16, CCM permits even sizes 4–16.
    /// Both modes default to 16 bytes.
    pub tag_len: u8,
    /// Optional DER `SET OF Attribute` used as authenticated additional data.
    pub auth_attrs: Option<&'a [u8]>,
}

impl Default for AuthOptions<'_> {
    fn default() -> Self {
        Self {
            mode: AuthMode::Gcm,
            tag_len: 16,
            auth_attrs: None,
        }
    }
}

impl AuthOptions<'_> {
    fn cipher(self, nonce: &[u8]) -> Cipher<'_> {
        let tag_len = self.tag_len;
        match self.mode {
            AuthMode::Gcm => Cipher::Sm4Gcm { nonce, tag_len },
            AuthMode::Ccm => Cipher::Sm4Ccm { nonce, tag_len },
        }
    }
}

/// Seal with a fresh content key and 96-bit nonce using SM4-GCM, 128-bit tag.
pub fn seal_auth(
    family: Family,
    recipients: &[Recipient<'_>],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    seal_auth_with(family, recipients, plaintext, AuthOptions::default())
}

/// Seal using the specified mode and authenticated attributes. The content
/// key and nonce are freshly generated for each message.
pub fn seal_auth_with(
    family: Family,
    recipients: &[Recipient<'_>],
    plaintext: &[u8],
    opts: AuthOptions<'_>,
) -> Result<Vec<u8>> {
    check_size(plaintext)?;
    let attrs = encode_attrs(0xa0, opts.auth_attrs)?;
    let nonce = sm4::generate_nonce()?;
    let cipher = opts.cipher(&nonce);
    cipher.check(family, Some(plaintext))?;
    let sealed = recipient::seal(family, recipients)?;
    let encrypted = sm4::encrypt(
        &sealed.key,
        plaintext,
        cipher.options(opts.auth_attrs.unwrap_or_default())?,
    )?;
    let content = EncryptedContentInfo::data(family, cipher, &encrypted.ciphertext).to_der()?;
    let tag = der::octets(&encrypted.tag.ok_or(Error::Invalid)?)?;
    let kind = Kind::AuthEnvelopedData;
    let version = der::integer(envelope_version(family, kind)?)?;
    let body = der::seq(&[&version, &sealed.infos, &content, &attrs, &tag])?;
    wrap(family, kind, &body)
}

/// Require SM4-GCM, a 16-byte tag and absent authenticated attributes.
/// Outbound messages use 12-byte nonces. Incoming GCM nonces may be 12–16 bytes.
pub fn open_auth(input: &[u8], key: Receiver<'_>) -> Result<Zeroizing<Vec<u8>>> {
    open_auth_with(input, key, AuthOptions::default())
}

/// Authenticate and decrypt an attached Data value. Expected attributes are
/// supplied independently by the application, not inferred from the wire.
pub fn open_auth_with(
    input: &[u8],
    key: Receiver<'_>,
    opts: AuthOptions<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    key.validate()?;
    let (envelope, recipients) = read(input, Kind::AuthEnvelopedData)?;
    let nonce = match envelope.content.cipher {
        Cipher::Sm4Gcm { nonce, .. } | Cipher::Sm4Ccm { nonce, .. } => nonce,
        _ => return Err(Error::Invalid),
    };
    if opts.cipher(nonce) != envelope.content.cipher
        || envelope.auth_attrs.as_deref() != opts.auth_attrs
    {
        return Err(Error::Authentication);
    }
    let secret = recipients
        .ok_or(Error::Invalid)?
        .recover(key, envelope.content.cipher)?;
    envelope
        .content
        .decrypt_sm4(&secret, envelope.mac, opts.auth_attrs.unwrap_or_default())
}

fn read(input: &[u8], expected: Kind) -> Result<(Envelope<'_>, Option<recipient::Recipients<'_>>)> {
    let (family, kind, body) = unwrap(input)?;
    if kind != expected {
        return Err(Error::Invalid);
    }
    Envelope::parse(family, kind, body)
}

/// EnvelopedData using SM4-CBC. This format does not authenticate content.
pub fn seal(family: Family, recipients: &[Recipient<'_>], plaintext: &[u8]) -> Result<Vec<u8>> {
    check_size(plaintext)?;
    let sealed = recipient::seal(family, recipients)?;
    let content = content::encrypt_cbc(family, &sealed.key, plaintext)?;
    let body = der::seq(&[&der::integer(2)?, &sealed.infos, &content])?;
    wrap(family, Kind::EnvelopedData, &body)
}

/// Open a CBC EnvelopedData after authenticating it at the protocol layer.
pub fn open(input: &[u8], key: Receiver<'_>) -> Result<Zeroizing<Vec<u8>>> {
    key.validate()?;
    let (envelope, recipients) = read(input, Kind::EnvelopedData)?;
    let secret = recipients
        .ok_or(Error::Invalid)?
        .recover(key, envelope.content.cipher)?;
    envelope.content.decrypt_sm4(&secret, None, &[])
}

fn check_external_key(key: &[u8]) -> Result<()> {
    if key.len() != sm4::KEY_SIZE {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// EncryptedData using an external 16-byte SM4 key with CBC and PKCS#7. The
/// message contains neither recipients nor an authentication tag.
pub fn encrypt(family: Family, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    check_external_key(key)?;
    check_size(plaintext)?;
    encrypted_data(family, &content::encrypt_cbc(family, key, plaintext)?)
}

fn encrypted_data(family: Family, content: &[u8]) -> Result<Vec<u8>> {
    wrap(
        family,
        Kind::EncryptedData,
        &der::seq(&[&der::integer(2)?, content])?,
    )
}

/// Decrypt CBC EncryptedData using an external 16-byte SM4 key.
/// A wrong key length is [Error::Invalid]. Authenticate the message separately
/// before calling, since successful padding does not establish integrity.
pub fn decrypt(input: &[u8], key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    check_external_key(key)?;
    let (message, _) = read(input, Kind::EncryptedData)?;
    message.content.decrypt_sm4(key, None, &[])
}

/// Direct SM9-XOR EncryptedData, with the recipient Identifier supplied
/// separately because EncryptedData carries no recipient metadata.
pub fn encrypt_sm9(
    master: &sm9::EncMaster,
    identifier: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    check_size(plaintext)?;
    let id = identity::sm9_id(identifier)?;
    let ciphertext = master.encrypt(id, plaintext, sm9::EncryptOptions::default())?;
    let content = EncryptedContentInfo::data(Family::Sm9, Cipher::Sm9Xor, &ciphertext).to_der()?;
    encrypted_data(Family::Sm9, &content)
}

/// Decrypt direct SM9-XOR EncryptedData using an external Identifier.
pub fn decrypt_sm9(
    user: &sm9::EncUser,
    identifier: &[u8],
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (message, _) = read(input, Kind::EncryptedData)?;
    if message.content.cipher != Cipher::Sm9Xor {
        return Err(Error::Invalid);
    }
    let id = identity::sm9_id(identifier)?;
    user.decrypt(
        id,
        message.content.attached_data()?,
        sm9::DecryptOptions::default(),
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::Authentication)
}
