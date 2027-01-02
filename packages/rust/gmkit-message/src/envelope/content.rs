//! EncryptedContentInfo (section 9). The `[0]` and `[2]` tags have different
//! meanings in the two standards even though the underlying types coincide.

use crate::{Error, Family, Kind, Result, der, oid};
use gmkit::sm4;
use zeroize::Zeroizing;

use super::recipient;

/// Supported content encryption algorithms. ICVlen is expressed in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher<'a> {
    /// SM4-CBC with PKCS#7 padding. The protocol must authenticate it separately.
    Sm4Cbc {
        /// 16-byte initialization vector carried as an OCTET STRING.
        iv: &'a [u8],
    },
    /// SM4-GCM with a separate authentication tag.
    Sm4Gcm {
        /// Nonce of 12 through 16 bytes.
        nonce: &'a [u8],
        /// Tag length in bytes, from 12 through 16.
        tag_len: u8,
    },
    /// SM4-CCM with a separate authentication tag.
    Sm4Ccm {
        /// Nonce of 7 through 13 bytes. Its length determines the message size limit.
        nonce: &'a [u8],
        /// Even tag length in bytes, from 4 through 16.
        tag_len: u8,
    },
    /// Direct SM9 identity-based encryption with XOR and SM3 authentication.
    Sm9Xor,
}

impl<'a> Cipher<'a> {
    pub(super) fn tag_len(self) -> Option<u8> {
        match self {
            Self::Sm4Gcm { tag_len, .. } | Self::Sm4Ccm { tag_len, .. } => Some(tag_len),
            _ => None,
        }
    }

    pub(super) fn options(self, aad: &'a [u8]) -> Result<sm4::Options<'a>> {
        let mut options = match self {
            Self::Sm4Cbc { iv } if aad.is_empty() => sm4::Options {
                mode: sm4::Mode::Cbc,
                iv,
                ..Default::default()
            },
            Self::Sm4Gcm { nonce, .. } => sm4::Options::gcm(nonce, aad),
            Self::Sm4Ccm { nonce, .. } => sm4::Options::ccm(nonce, aad),
            _ => return Err(Error::Invalid),
        };
        options.tag_len = self.tag_len().map(usize::from);
        Ok(options)
    }

    pub(super) fn check(self, family: Family, ciphertext: Option<&[u8]>) -> Result<()> {
        let valid = match self {
            Self::Sm4Cbc { iv } => {
                iv.len() == sm4::BLOCK_SIZE
                    && ciphertext.is_none_or(|bytes| {
                        !bytes.is_empty() && bytes.len().is_multiple_of(sm4::BLOCK_SIZE)
                    })
            }
            Self::Sm4Gcm { nonce, tag_len } => {
                (12..=16).contains(&nonce.len()) && (12..=16).contains(&tag_len)
            }
            Self::Sm4Ccm { nonce, tag_len } => {
                (7..=13).contains(&nonce.len())
                    && (4..=16).contains(&tag_len)
                    && tag_len.is_multiple_of(2)
                    && ciphertext.is_none_or(|bytes| {
                        (bytes.len() as u128) < 1u128 << (8 * (15 - nonce.len()))
                    })
            }
            Self::Sm9Xor => {
                if let Some(value) = ciphertext {
                    recipient::validate_ibe(value, false)?;
                }
                family == Family::Sm9
            }
        };
        if valid { Ok(()) } else { Err(Error::Invalid) }
    }

    fn algorithm(self) -> Result<Vec<u8>> {
        match self {
            Self::Sm4Cbc { iv } => Ok(der::seq(&[oid::SM4_CBC, &der::octets(iv)?])?),
            Self::Sm4Ccm { nonce, tag_len } | Self::Sm4Gcm { nonce, tag_len } => {
                let id = if matches!(self, Self::Sm4Gcm { .. }) {
                    oid::SM4_GCM
                } else {
                    oid::SM4_CCM
                };
                let parameters = der::seq(&[&der::octets(nonce)?, &der::integer(tag_len)?])?;
                Ok(der::seq(&[id, &parameters])?)
            }
            Self::Sm9Xor => Ok(der::seq(&[oid::SM9_XOR])?),
        }
    }

    fn parse(body: &'a [u8]) -> Result<Self> {
        let mut alg = der::Reader::new(body);
        let id = alg.full(6)?;
        let cipher = if id == oid::SM4_CBC {
            Self::Sm4Cbc { iv: alg.take(4)? }
        } else if id == oid::SM4_GCM || id == oid::SM4_CCM {
            let mut params = der::Reader::new(alg.take(0x30)?);
            let nonce = params.take(4)?;
            let tag_len = params.byte_int()?;
            params.finish()?;
            if id == oid::SM4_GCM {
                Self::Sm4Gcm { nonce, tag_len }
            } else {
                Self::Sm4Ccm { nonce, tag_len }
            }
        } else if id == oid::SM9_XOR {
            Self::Sm9Xor
        } else {
            return Err(Error::Unsupported);
        };
        alg.finish()?;
        Ok(cipher)
    }
}

/// The optional encryptedContent distinguishes a detached ciphertext (None)
/// from an attached, empty AEAD ciphertext (Some(&[])).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedContentInfo<'a> {
    /// Outer family, which determines the implicit field tags.
    pub family: Family,
    /// Type of the inner plaintext. High-level decryption expects [Kind::Data].
    pub content_type: Kind,
    /// Content encryption algorithm and its public parameters.
    pub cipher: Cipher<'a>,
    /// Encrypted bytes or `None` if detached. The AEAD tag is stored separately.
    pub ciphertext: Option<&'a [u8]>,
    /// First shared information field, tagged `[1]` for SM2 or `[0]` for SM9.
    pub shared_info1: Option<&'a [u8]>,
    /// Second shared information field, tagged `[2]` for SM2 or `[1]` for SM9.
    pub shared_info2: Option<&'a [u8]>,
}

impl<'a> EncryptedContentInfo<'a> {
    pub(super) fn data(family: Family, cipher: Cipher<'a>, ciphertext: &'a [u8]) -> Self {
        Self {
            family,
            content_type: Kind::Data,
            cipher,
            ciphertext: Some(ciphertext),
            shared_info1: None,
            shared_info2: None,
        }
    }

    /// Encode a SEQUENCE, without the ContentInfo wrapper.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        self.cipher.check(self.family, self.ciphertext)?;
        let algorithm = self.cipher.algorithm()?;
        let fields = match self.family {
            Family::Sm2 => [self.ciphertext, self.shared_info1, self.shared_info2],
            Family::Sm9 => [self.shared_info1, self.shared_info2, self.ciphertext],
        };
        let mut items = Vec::new();
        for (tag, field) in [0x80, 0x81, 0x82].into_iter().zip(fields) {
            if let Some(value) = field {
                items.push(der::tlv(tag, &[value])?);
            }
        }
        let mut parts = vec![self.family.oid(self.content_type), &algorithm];
        parts.extend(items.iter().map(Vec::as_slice));
        Ok(der::seq(&parts)?)
    }

    /// The enclosing ContentInfo determines which schema to use.
    pub fn from_der(family: Family, input: &'a [u8]) -> Result<Self> {
        let mut reader = crate::sequence(input)?;
        let content_type = family.kind(reader.full(6)?)?;
        let cipher = Cipher::parse(reader.take(0x30)?)?;
        let mut field = |tag| reader.next_is(tag).then(|| reader.take(tag)).transpose();
        let values = (field(0x80)?, field(0x81)?, field(0x82)?);
        reader.finish()?;
        let (ciphertext, shared_info1, shared_info2) = match family {
            Family::Sm2 => values,
            Family::Sm9 => (values.2, values.0, values.1),
        };
        cipher.check(family, ciphertext)?;
        Ok(Self {
            family,
            content_type,
            cipher,
            ciphertext,
            shared_info1,
            shared_info2,
        })
    }

    /// The high-level helpers do not interpret shared information or nested
    /// messages. Require callers using such profiles to process them explicitly.
    pub(super) fn attached_data(self) -> Result<&'a [u8]> {
        if self.content_type != Kind::Data
            || self.shared_info1.is_some()
            || self.shared_info2.is_some()
        {
            return Err(Error::Unsupported);
        }
        self.ciphertext.ok_or(Error::Unsupported)
    }

    pub(super) fn decrypt_sm4(
        self,
        key: &[u8],
        mac: Option<&[u8]>,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let ciphertext = self.attached_data()?;
        let opts = self.cipher.options(aad)?;
        sm4::decrypt(key, ciphertext, mac, opts)
            .map(Zeroizing::new)
            .map_err(|_| Error::Authentication)
    }
}

/// The IV is public, but freshly generated for each CBC operation.
pub(super) fn encrypt_cbc(family: Family, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let iv = sm4::generate_key()?;
    let cipher = Cipher::Sm4Cbc { iv: iv.as_slice() };
    let encrypted = sm4::encrypt(key, plaintext, cipher.options(&[])?)?;
    EncryptedContentInfo::data(family, cipher, &encrypted.ciphertext).to_der()
}
