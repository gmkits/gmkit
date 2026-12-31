use crate::kem::Derivation;
use crate::keys::random_scalar;
use crate::{
    EncMaster, EncUser, Error, MAX_SINGLE_IBE_CIPHERTEXT_BYTES as MAX_CT,
    MAX_SINGLE_IBE_PLAINTEXT_BYTES as MAX_PT, Result, der,
};
use hmac::{Hmac, Mac};
use sm3::{Digest, Sm3};
use sm4::{
    Sm4,
    cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit, block_padding::Pkcs7},
};
use sm9_core::Fr;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scheme {
    #[default]
    Xor,
    Ecb,
    CbcZeroIv,
    CbcPrefixedIv,
}

impl Scheme {
    fn tag(self) -> u8 {
        match self {
            Self::Xor => 0,
            Self::Ecb => 1,
            Self::CbcZeroIv | Self::CbcPrefixedIv => 2,
        }
    }
    fn key_len(self, len: usize) -> usize {
        if self == Self::Xor { len } else { 16 }
    }
    fn valid_size(self, c2: usize, limit: usize) -> bool {
        match self {
            Self::Xor => (1..=limit).contains(&c2),
            Self::Ecb | Self::CbcZeroIv => {
                c2.is_multiple_of(16) && (16..=MAX_PT + 16).contains(&c2)
            }
            Self::CbcPrefixedIv => c2.is_multiple_of(16) && (32..=MAX_PT + 32).contains(&c2),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MacMode {
    #[default]
    Standard,
    Legacy,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MacPolicy {
    #[default]
    Standard,
    Legacy,
    Dual,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct EncryptOptions {
    pub scheme: Scheme,
    pub mac: MacMode,
    pub compressed: bool,
}
/// Both CBC formats carry EnType=2. Choose one in advance, never probe both.
#[derive(Clone, Copy, Debug)]
pub struct DecryptOptions {
    pub scheme: Scheme,
    pub mac: MacPolicy,
    /// Accept a compressed C1 in addition to the uncompressed form.
    pub compressed: bool,
}
impl Default for DecryptOptions {
    fn default() -> Self {
        Self {
            scheme: Scheme::Xor,
            mac: MacPolicy::Standard,
            compressed: true,
        }
    }
}

fn standard(c2: &[u8], k2: &[u8]) -> [u8; 32] {
    Sm3::new()
        .chain_update(c2)
        .chain_update(k2)
        .finalize()
        .into()
}
fn legacy(c2: &[u8], k2: &[u8]) -> Result<[u8; 32]> {
    let mut mac = Hmac::<Sm3>::new_from_slice(k2).map_err(|_| Error::InvalidKey)?;
    mac.update(c2);
    Ok(mac.finalize().into_bytes().into())
}

fn verify(policy: MacPolicy, c2: &[u8], k2: &[u8], c3: &[u8]) -> Result<()> {
    let valid = match policy {
        MacPolicy::Standard => standard(c2, k2).ct_eq(c3),
        MacPolicy::Legacy => legacy(c2, k2)?.ct_eq(c3),
        MacPolicy::Dual => standard(c2, k2).ct_eq(c3) | legacy(c2, k2)?.ct_eq(c3),
    };
    if !bool::from(valid) {
        return Err(Error::Authentication);
    }
    Ok(())
}

pub(crate) fn block_encrypt(key: &[u8], iv: Option<&[u8]>, plaintext: &[u8]) -> Result<Vec<u8>> {
    let size = plaintext
        .len()
        .checked_add(16 - plaintext.len() % 16)
        .ok_or(Error::InvalidInput)?;
    let mut buf = Zeroizing::new(vec![0; size]);
    match iv {
        Some(iv) => cbc::Encryptor::<Sm4>::new_from_slices(key, iv)
            .map_err(|_| Error::InvalidKey)?
            .encrypt_padded_b2b::<Pkcs7>(plaintext, &mut buf),
        None => ecb::Encryptor::<Sm4>::new_from_slice(key)
            .map_err(|_| Error::InvalidKey)?
            .encrypt_padded_b2b::<Pkcs7>(plaintext, &mut buf),
    }
    .map_err(|_| Error::InvalidInput)?;
    Ok(std::mem::take(&mut *buf))
}

pub(crate) fn block_decrypt(
    key: &[u8],
    iv: Option<&[u8]>,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(vec![0; ciphertext.len()]);
    let size = match iv {
        Some(iv) => cbc::Decryptor::<Sm4>::new_from_slices(key, iv)
            .map_err(|_| Error::InvalidKey)?
            .decrypt_padded_b2b::<Pkcs7>(ciphertext, &mut buf),
        None => ecb::Decryptor::<Sm4>::new_from_slice(key)
            .map_err(|_| Error::InvalidKey)?
            .decrypt_padded_b2b::<Pkcs7>(ciphertext, &mut buf),
    }
    .map_err(|_| Error::Authentication)?
    .len();
    buf.truncate(size);
    Ok(buf)
}

fn xor(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter().zip(key).map(|(a, b)| a ^ b).collect()
}

struct Ciphertext<'a> {
    c1: &'a [u8],
    c2: &'a [u8],
    c3: &'a [u8],
}
impl<'a> Ciphertext<'a> {
    fn parse(input: &'a [u8], options: DecryptOptions, limit: usize) -> Result<Self> {
        if input.len() > MAX_CT
            || (options.scheme != Scheme::Xor && options.mac != MacPolicy::Standard)
        {
            return Err(Error::InvalidInput);
        }
        let mut reader = der::Reader::new(input);
        let mut seq = der::Reader::new(reader.take(0x30)?);
        reader.finish()?;
        if seq.take(2)? != [options.scheme.tag()] {
            return Err(Error::InvalidInput);
        }
        let c1 = seq.bits()?;
        let c3 = seq.take(4)?;
        let c2 = seq.take(4)?;
        seq.finish()?;
        if !(c1.len() == 65 || options.compressed && c1.len() == 33)
            || c3.len() != 32
            || !options.scheme.valid_size(c2.len(), limit)
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self { c1, c2, c3 })
    }
    fn encode(&self, scheme: Scheme) -> Result<Vec<u8>> {
        der::tlv(
            0x30,
            &[
                &[2, 1, scheme.tag()],
                &der::bits(self.c1)?,
                &der::tlv(4, &[self.c3])?,
                &der::tlv(4, &[self.c2])?,
            ],
        )
    }
}

impl EncMaster {
    /// Original 0.10.3 wire format and size restriction.
    pub fn encrypt_legacy(&self, id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > 255 {
            return Err(Error::InvalidInput);
        }
        self.encrypt(
            id,
            plaintext,
            EncryptOptions {
                mac: MacMode::Legacy,
                ..Default::default()
            },
        )
    }

    pub fn encrypt(&self, id: &[u8], plaintext: &[u8], options: EncryptOptions) -> Result<Vec<u8>> {
        if !(1..=MAX_PT).contains(&plaintext.len())
            || (options.scheme != Scheme::Xor && options.mac != MacMode::Standard)
        {
            return Err(Error::InvalidInput);
        }
        let mut iv = [0u8; 16];
        if options.scheme == Scheme::CbcPrefixedIv {
            getrandom::fill(&mut iv).map_err(|_| Error::Randomness)?;
        }
        self.encrypt_with(id, plaintext, options, random_scalar, &iv)
    }

    fn encrypt_with(
        &self,
        id: &[u8],
        plaintext: &[u8],
        options: EncryptOptions,
        random: impl FnMut() -> Result<Fr>,
        iv: &[u8; 16],
    ) -> Result<Vec<u8>> {
        let first = options.scheme.key_len(plaintext.len());
        let pair =
            self.seal_material(id, Derivation::new(first, 32)?, options.compressed, random)?;
        let (k1, k2) = pair
            .secret
            .split_at_checked(first)
            .ok_or(Error::InvalidKey)?;
        let c2 = match options.scheme {
            Scheme::Xor => xor(plaintext, k1),
            Scheme::Ecb => block_encrypt(k1, None, plaintext)?,
            Scheme::CbcZeroIv => block_encrypt(k1, Some(&[0; 16]), plaintext)?,
            Scheme::CbcPrefixedIv => {
                let encrypted = block_encrypt(k1, Some(iv), plaintext)?;
                let mut data =
                    Vec::with_capacity(encrypted.len().checked_add(16).ok_or(Error::InvalidInput)?);
                data.extend_from_slice(iv);
                data.extend_from_slice(&encrypted);
                data
            }
        };
        let c3 = match options.mac {
            MacMode::Standard => standard(&c2, k2),
            MacMode::Legacy => legacy(&c2, k2)?,
        };
        Ciphertext {
            c1: &pair.ciphertext,
            c2: &c2,
            c3: &c3,
        }
        .encode(options.scheme)
    }
}

impl EncUser {
    /// Compatible reader for the original XOR-only API, including strict sizes.
    pub fn decrypt_legacy(&self, id: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > 367 {
            return Err(Error::Authentication);
        }
        self.decrypt_checked(
            id,
            ciphertext,
            DecryptOptions {
                scheme: Scheme::Xor,
                mac: MacPolicy::Dual,
                compressed: false,
            },
            255,
        )
        .map_err(|_| Error::Authentication)
    }

    pub fn decrypt(
        &self,
        id: &[u8],
        ciphertext: &[u8],
        options: DecryptOptions,
    ) -> Result<Vec<u8>> {
        self.decrypt_checked(id, ciphertext, options, MAX_PT)
            .map_err(|_| Error::Authentication)
    }

    fn decrypt_checked(
        &self,
        id: &[u8],
        input: &[u8],
        options: DecryptOptions,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let Ciphertext { c1, c2, c3 } = Ciphertext::parse(input, options, limit)?;
        let first = options.scheme.key_len(c2.len());
        let key = self.open_material(id, c1, Derivation::new(first, 32)?)?;
        let (k1, k2) = key.split_at_checked(first).ok_or(Error::InvalidKey)?;
        // In the prefixed format C2 includes the IV. Authenticate before splitting.
        verify(options.mac, c2, k2, c3)?;
        let mut message = match options.scheme {
            Scheme::Xor => Zeroizing::new(xor(c2, k1)),
            Scheme::Ecb => block_decrypt(k1, None, c2)?,
            Scheme::CbcZeroIv => block_decrypt(k1, Some(&[0; 16]), c2)?,
            Scheme::CbcPrefixedIv => {
                let (iv, data) = c2.split_at_checked(16).ok_or(Error::InvalidInput)?;
                block_decrypt(k1, Some(iv), data)?
            }
        };
        // PKCS#7 can conceal an overlong plaintext inside a legal-size ciphertext.
        if !(1..=limit).contains(&message.len()) {
            return Err(Error::Authentication);
        }
        Ok(std::mem::take(&mut *message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::tests::{ZERO_NEXT, sample_master};
    use crate::keys::scalar;
    use hex_literal::hex;
    const MESSAGE: &[u8] = b"Chinese IBE standard";
    const C1: [u8; 65] = hex!(
        "042445471164490618E1EE20528FF1D545B0F14C8BCAA44544F03DAB5DAC07D8FF42FFCA97D57CDDC05EA405F2E586FEB3A6930715532B8000759F13059ED59AC0"
    );
    const CBC: [u8; 32] = hex!("E05B6FAC6F11B965268C994F00DBA7A8132C95745B2CACB382FBFD906D9BA86A");
    const NO_PREFIX_TAG: [u8; 32] =
        hex!("12AF121DE3795AA514D0C6E7949CE479807E8B03140DCA09D18DD075E47EB03C");

    fn fixture(scheme: Scheme, c2: &[u8], c3: &[u8]) -> Result<()> {
        let m = sample_master()?;
        let user = m.extract(b"Bob")?;
        let r = hex!("0000AAC0541779C8FC45E3E2CB25C12B5D2576B2129AE8BB5EE2CBE5EC9E785C");
        let encoded = m.encrypt_with(
            b"Bob",
            MESSAGE,
            EncryptOptions {
                scheme,
                ..Default::default()
            },
            || scalar(&r),
            &[0; 16],
        )?;
        let expected = Ciphertext { c1: &C1, c2, c3 }.encode(scheme)?;
        assert_eq!(encoded, expected);
        let id = match scheme {
            Scheme::Xor => "fixed-ibe-xor",
            Scheme::Ecb => "fixed-ibe-ecb",
            Scheme::CbcZeroIv => "fixed-ibe-zero",
            Scheme::CbcPrefixedIv => "fixed-ibe-prefix",
        };
        crate::observed(id, "pass", &[MESSAGE, c2, c3]);
        assert_eq!(
            user.decrypt(
                b"Bob",
                &expected,
                DecryptOptions {
                    scheme,
                    ..Default::default()
                }
            )?,
            MESSAGE
        );
        Ok(())
    }

    #[test]
    fn standard_xor() -> Result<()> {
        fixture(
            Scheme::Xor,
            &hex!("1B5F5B0E951489682F3E64E1378CDD5DA9513B1C"),
            &hex!("BA672387BCD6DE5016A158A52BB2E7FC429197BCAB70B25AFEE37A2B9DB9F367"),
        )
    }

    // GM/T 0044.5-2016 D.2
    #[test]
    fn historical_ecb() -> Result<()> {
        fixture(
            Scheme::Ecb,
            &hex!("E05B6FAC6F11B965268C994F00DBA7A8BB00FD60583546CBDF4649250863F10A"),
            &hex!("FD3C98DD92C44C68332675A370CCEEDE31E0C5CD209C257601149D12B394A2BE"),
        )
    }

    #[test]
    fn zero_iv_cbc() -> Result<()> {
        fixture(Scheme::CbcZeroIv, &CBC, &NO_PREFIX_TAG)
    }

    // Project regression using A.5 inputs and SM3 over the complete prefixed C2 || K2.
    #[test]
    fn standard_prefixed_cbc() -> Result<()> {
        fixture(
            Scheme::CbcPrefixedIv,
            &[&[0u8; 16][..], &CBC].concat(),
            &hex!("97dba4373f1bfd6849aa030868394ff0af58aedf8548ffc736c199376aba9a34"),
        )
    }

    // The printed C3 in GB/T 38635.2-2020 p.36 matches C2 without the IV.
    // Accepting it for the prefixed scheme would leave the IV unauthenticated.
    #[test]
    fn reject_printed_cbc() -> Result<()> {
        let user = sample_master()?.extract(b"Bob")?;
        let scheme = Scheme::CbcPrefixedIv;
        let c2 = [&[0u8; 16][..], &CBC].concat();
        let encoded = Ciphertext {
            c1: &C1,
            c2: &c2,
            c3: &NO_PREFIX_TAG,
        }
        .encode(scheme)?;
        assert!(
            user.decrypt(
                b"Bob",
                &encoded,
                DecryptOptions {
                    scheme,
                    ..Default::default()
                }
            )
            .is_err()
        );
        crate::observed(
            "fixed-ibe-printed",
            "reject",
            &[MESSAGE, &c2, &NO_PREFIX_TAG],
        );
        Ok(())
    }

    #[test]
    fn zero_k1() -> Result<()> {
        let m = EncMaster::generate()?;
        let bob = m.extract(b"Bob")?;
        for scheme in [
            Scheme::Xor,
            Scheme::Ecb,
            Scheme::CbcZeroIv,
            Scheme::CbcPrefixedIv,
        ] {
            let opts = DecryptOptions {
                scheme,
                ..Default::default()
            };
            let mut attempts = 0;
            ZERO_NEXT.set(true);
            let mut encoded = m.encrypt_with(
                b"Bob",
                MESSAGE,
                EncryptOptions {
                    scheme,
                    compressed: true,
                    ..Default::default()
                },
                || {
                    attempts += 1;
                    random_scalar()
                },
                &[7; 16],
            )?;
            assert_eq!(attempts, 2);
            assert_eq!(bob.decrypt(b"Bob", &encoded, opts)?, MESSAGE);
            ZERO_NEXT.set(true);
            assert!(bob.decrypt(b"Bob", &encoded, opts).is_err());
            assert!(!ZERO_NEXT.get());
            let profile = match scheme {
                Scheme::Xor => 0,
                Scheme::Ecb => 1,
                Scheme::CbcZeroIv => 2,
                Scheme::CbcPrefixedIv => 3,
            };
            println!("SM9CASE fixed-zero-k1-{profile} pass {profile}");
            assert!(
                bob.decrypt(
                    b"Bob",
                    &encoded,
                    DecryptOptions {
                        compressed: false,
                        ..opts
                    }
                )
                .is_err()
            );
            assert!(
                bob.decrypt(
                    b"Bob",
                    &encoded,
                    DecryptOptions {
                        mac: MacPolicy::Legacy,
                        ..opts
                    }
                )
                .is_err()
            );
            if scheme != Scheme::Xor {
                assert!(
                    bob.decrypt(
                        b"Bob",
                        &encoded,
                        DecryptOptions {
                            mac: MacPolicy::Dual,
                            ..opts
                        }
                    )
                    .is_err()
                );
                assert!(
                    m.encrypt(
                        b"Bob",
                        MESSAGE,
                        EncryptOptions {
                            scheme,
                            mac: MacMode::Legacy,
                            ..Default::default()
                        }
                    )
                    .is_err()
                );
            }
            let offset = encoded.len() - Ciphertext::parse(&encoded, opts, MAX_PT)?.c2.len();
            *encoded.get_mut(offset).ok_or(Error::InvalidInput)? ^= 1;
            assert!(bob.decrypt(b"Bob", &encoded, opts).is_err());
        }
        Ok(())
    }

    #[test]
    fn legacy_limits_and_mac_policies() -> Result<()> {
        let m = EncMaster::generate()?;
        let user = m.extract(b"Bob")?;
        assert!(m.encrypt_legacy(b"Bob", b"").is_err());
        assert!(m.encrypt_legacy(b"Bob", &[42; 256]).is_err());
        let legacy = m.encrypt_legacy(b"Bob", &[42; 255])?;
        assert_eq!(legacy.len(), 367);
        assert!(
            user.decrypt(b"Bob", &legacy, DecryptOptions::default())
                .is_err()
        );
        assert_eq!(user.decrypt_legacy(b"Bob", &legacy)?, [42; 255]);
        assert_eq!(
            user.decrypt(
                b"Bob",
                &legacy,
                DecryptOptions {
                    mac: MacPolicy::Legacy,
                    ..Default::default()
                }
            )?,
            [42; 255]
        );
        for (len, compressed) in [(1, false), (255, false), (256, false), (128, true)] {
            let p = vec![8; len];
            let ct = m.encrypt(
                b"Bob",
                &p,
                EncryptOptions {
                    compressed,
                    ..Default::default()
                },
            )?;
            assert_eq!(
                user.decrypt_legacy(b"Bob", &ct).is_ok(),
                len <= 255 && !compressed
            );
            assert_eq!(user.decrypt(b"Bob", &ct, DecryptOptions::default())?, p);
            assert!(
                user.decrypt(
                    b"Bob",
                    &ct,
                    DecryptOptions {
                        mac: MacPolicy::Legacy,
                        ..Default::default()
                    }
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn der_length_steps() -> Result<()> {
        for (len, head) in [
            (20, &[0x30, 127][..]),
            (21, &[0x30, 129, 128]),
            (147, &[0x30, 129, 255]),
            (148, &[0x30, 130, 1, 0]),
            (65_426, &[0x30, 130, 255, 255]),
            (65_427, &[0x30, 131, 1, 0, 0]),
            (16_777_105, &[0x30, 131, 255, 255, 255]),
            (16_777_106, &[0x30, 132, 1, 0, 0, 0]),
        ] {
            let ct = Ciphertext {
                c1: &C1,
                c2: &vec![0; len],
                c3: &[0; 32],
            }
            .encode(Scheme::Xor)?;
            assert!(ct.starts_with(head));
            assert_eq!(
                Ciphertext::parse(&ct, DecryptOptions::default(), MAX_PT)?
                    .c2
                    .len(),
                len
            );
            println!("SM9CASE der-outer-{len} pass");
        }
        // The eight corresponding inner OCTET STRING headers are checked in der::tests.
        Ok(())
    }

    #[test]
    fn authenticated_size_limits() -> Result<()> {
        let m = EncMaster::generate()?;
        let user = m.extract(b"Bob")?;
        let scheme = Scheme::CbcPrefixedIv;
        let write = EncryptOptions {
            scheme,
            ..Default::default()
        };
        let read = DecryptOptions {
            scheme,
            ..Default::default()
        };
        for size in [MAX_PT, MAX_PT + 1] {
            let data = vec![0; size];
            // The internal fixture writer bypasses the public plaintext limit only.
            let encoded = if size == MAX_PT {
                m.encrypt(b"Bob", &data, write)?
            } else {
                assert!(m.encrypt(b"Bob", &data, write).is_err());
                m.encrypt_with(b"Bob", &data, write, random_scalar, &[5; 16])?
            };
            assert_eq!(encoded.len(), MAX_CT);
            let parts = Ciphertext::parse(&encoded, read, MAX_PT)?;
            let k = user.open_material(b"Bob", parts.c1, Derivation::new(16, 32)?)?;
            verify(
                read.mac,
                parts.c2,
                k.get(16..).ok_or(Error::InvalidInput)?,
                parts.c3,
            )?;
            let result = user.decrypt(b"Bob", &encoded, read);
            let outcome = if result.is_ok() { "pass" } else { "reject" };
            println!("SM9CASE padded-{size} {outcome}");
            if size == MAX_PT {
                assert_eq!(result?, data);
            } else {
                assert!(result.is_err());
            }
        }
        assert!(user.decrypt(b"Bob", &vec![0; MAX_CT + 1], read).is_err());
        Ok(())
    }
}
