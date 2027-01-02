//! GmSSL-compatible SM9 PEM. PrivateKeyInfo is wrapped in PBES2 with
//! PBKDF2-HMAC-SM3 and SM4-CBC-PKCS7. File I/O belongs to the adapters.
use crate::der::{Reader, bits, tlv};
use crate::primitives::block::{block_decrypt, block_encrypt};
use crate::{EncMaster, EncUser, Error, Result, SignMaster, SignUser, keys, points};
use base64ct::{Base64, Encoding};
use sm3::Sm3;
use zeroize::Zeroizing;

const SIGN_MASTER: &str = "ENCRYPTED SM9 SIGN MASTER KEY";
const SIGN_PUBLIC: &str = "SM9 SIGN MASTER PUBLIC KEY";
const SIGN_PRIVATE: &str = "ENCRYPTED SM9 SIGN PRIVATE KEY";
const ENC_MASTER: &str = "ENCRYPTED SM9 ENC MASTER KEY";
const ENC_PUBLIC: &str = "SM9 ENC MASTER PUBLIC KEY";
const ENC_PRIVATE: &str = "ENCRYPTED SM9 ENC PRIVATE KEY";
const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 5, 13];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 5, 12];
const HMAC_SM3: &[u8] = &[0x2a, 0x81, 0x1c, 0xcf, 0x55, 1, 0x83, 0x11, 2];
const SM4_CBC: &[u8] = &[0x2a, 0x81, 0x1c, 0xcf, 0x55, 1, 0x68, 2];
const SM9: &[u8] = &[0x2a, 0x81, 0x1c, 0xcf, 0x55, 1, 0x82, 0x2e];
const SM9_SIGN: &[u8] = &[0x2a, 0x81, 0x1c, 0xcf, 0x55, 1, 0x82, 0x2e, 1];
const SM9_ENC: &[u8] = &[0x2a, 0x81, 0x1c, 0xcf, 0x55, 1, 0x82, 0x2e, 3];
const ROUNDS: u32 = 65536;

fn encode(label: &str, der: &[u8]) -> Vec<u8> {
    let mut pem = format!("-----BEGIN {label}-----\n").into_bytes();
    for line in Base64::encode_string(der).as_bytes().chunks(64) {
        pem.extend_from_slice(line);
        pem.push(b'\n');
    }
    pem.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
    pem
}

fn decode(label: &str, pem: &[u8], max: usize) -> Result<Vec<u8>> {
    if pem.len() > 16384 || !pem.is_ascii() {
        return Err(Error::InvalidKey);
    }
    let text = std::str::from_utf8(pem)
        .map_err(|_| Error::InvalidKey)?
        .trim();
    let body = text
        .strip_prefix(&format!("-----BEGIN {label}-----"))
        .and_then(|v| v.strip_suffix(&format!("-----END {label}-----")))
        .ok_or(Error::InvalidKey)?;
    let compact: String = body
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | ' ' | '\t'))
        .collect();
    let data = Base64::decode_vec(&compact).map_err(|_| Error::InvalidKey)?;
    if data.is_empty() || data.len() > max {
        return Err(Error::InvalidKey);
    }
    Ok(data)
}

fn oid(value: &[u8]) -> Result<Vec<u8>> {
    tlv(6, &[value])
}
fn seq(parts: &[&[u8]]) -> Result<Vec<u8>> {
    tlv(0x30, parts)
}

fn sequence(data: &[u8]) -> Result<Reader<'_>> {
    let mut input = Reader::new(data);
    let contents = input.take(0x30)?;
    input.finish()?;
    Ok(Reader::new(contents))
}

fn require_oid(reader: &mut Reader<'_>, value: &[u8]) -> Result<()> {
    if reader.take(6)? != value {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

fn unsigned(n: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let start = n.iter().position(|b| *b != 0).ok_or(Error::InvalidKey)?;
    let raw = n.get(start..).ok_or(Error::InvalidKey)?;
    let prefix: &[u8] = if raw.first() >= Some(&128) { &[0] } else { &[] };
    Ok(Zeroizing::new(tlv(2, &[prefix, raw])?))
}

fn positive<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8]> {
    let raw = reader.take(2)?;
    match raw {
        [0, 128..=255, ..] => raw.get(1..).ok_or(Error::InvalidKey),
        [1..=127, ..] => Ok(raw),
        _ => Err(Error::InvalidKey),
    }
}

fn master_scalar(reader: &mut Reader<'_>) -> Result<crate::math::Fr> {
    let raw = positive(reader)?;
    let start = 32usize.checked_sub(raw.len()).ok_or(Error::InvalidKey)?;
    let mut buf = Zeroizing::new([0u8; 32]);
    buf.get_mut(start..)
        .ok_or(Error::InvalidKey)?
        .copy_from_slice(raw);
    keys::scalar(buf.as_ref())
}

fn password_key(password: &[u8], salt: &[u8], rounds: u32) -> Result<Zeroizing<[u8; 16]>> {
    if password.is_empty()
        || password.contains(&0)
        || salt.is_empty()
        || !(1..=1_000_000).contains(&rounds)
    {
        return Err(Error::InvalidInput);
    }
    let mut key = Zeroizing::new([0; 16]);
    pbkdf2::pbkdf2_hmac::<Sm3>(password, salt, rounds, key.as_mut());
    Ok(key)
}

fn protect(
    label: &str,
    password: &[u8],
    algorithm: &[u8],
    private: &[u8],
    public: &[u8],
) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    crate::random::fill(&mut salt)?;
    crate::random::fill(&mut iv)?;
    let key = password_key(password, &salt, ROUNDS)?;
    let inner = Zeroizing::new(seq(&[private, &bits(public)?])?);
    let octets = Zeroizing::new(tlv(4, &[&inner])?);
    let info = Zeroizing::new(seq(&[&[2, 1, 0], algorithm, &octets])?);
    let encrypted = block_encrypt(key.as_ref(), Some(&iv), &info)?;
    let params = seq(&[
        &tlv(4, &[&salt])?,
        &unsigned(&ROUNDS.to_be_bytes())?,
        &[2, 1, 16],
        &seq(&[&oid(HMAC_SM3)?])?,
    ])?;
    let kdf = seq(&[&oid(PBKDF2)?, &params])?;
    let enc = seq(&[&oid(SM4_CBC)?, &tlv(4, &[&iv])?])?;
    let pbes = seq(&[&oid(PBES2)?, &seq(&[&kdf, &enc])?])?;
    Ok(encode(label, &seq(&[&pbes, &tlv(4, &[&encrypted])?])?))
}

fn read_kdf<'a>(mut kdf: Reader<'a>) -> Result<(&'a [u8], u32)> {
    require_oid(&mut kdf, PBKDF2)?;
    let mut params = Reader::new(kdf.take(0x30)?);
    kdf.finish()?;
    let salt = params.take(4)?;
    let raw = positive(&mut params)?;
    if raw.len() > 4 {
        return Err(Error::InvalidKey);
    }
    let rounds = raw.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b));
    if params.next_is(2) && params.take(2)? != [16] {
        return Err(Error::InvalidKey);
    }
    // The v1 reader accepts omitted PRF or an optional ASN.1 NULL parameter.
    if params.next_is(0x30) {
        let mut prf = Reader::new(params.take(0x30)?);
        require_oid(&mut prf, HMAC_SM3)?;
        if prf.next_is(5) && !prf.take(5)?.is_empty() {
            return Err(Error::InvalidKey);
        }
        prf.finish()?;
    }
    params.finish()?;
    Ok((salt, rounds))
}

fn unprotect<T>(
    label: &str,
    pem: &[u8],
    password: &[u8],
    algorithm: &[u8],
    parse: impl FnOnce(&mut Reader<'_>) -> Result<T>,
) -> Result<T> {
    let der = decode(label, pem, 1024)?;
    let mut info = sequence(&der)?;
    let mut pbes = Reader::new(info.take(0x30)?);
    let ciphertext = info.take(4)?;
    info.finish()?;
    if !(16..=512).contains(&ciphertext.len()) || !ciphertext.len().is_multiple_of(16) {
        return Err(Error::InvalidKey);
    }
    require_oid(&mut pbes, PBES2)?;
    let mut params = Reader::new(pbes.take(0x30)?);
    pbes.finish()?;
    let (salt, rounds) = read_kdf(Reader::new(params.take(0x30)?))?;
    let mut enc = Reader::new(params.take(0x30)?);
    params.finish()?;
    require_oid(&mut enc, SM4_CBC)?;
    let iv = enc.take(4)?;
    enc.finish()?;
    if iv.len() != 16 {
        return Err(Error::InvalidKey);
    }
    let key = password_key(password, salt, rounds)?;
    let plaintext = block_decrypt(key.as_ref(), Some(iv), ciphertext)?;
    let mut pki = sequence(&plaintext)?;
    if pki.take(2)? != [0] || pki.take(0x30)? != Reader::new(algorithm).take(0x30)? {
        return Err(Error::InvalidKey);
    }
    let raw = pki.take(4)?;
    pki.finish()?;
    if raw.len() > 204 {
        return Err(Error::InvalidKey);
    }
    let mut inner = sequence(raw)?;
    let value = parse(&mut inner)?;
    inner.finish()?;
    Ok(value)
}

fn write_public(label: &str, point: &[u8]) -> Result<Vec<u8>> {
    Ok(encode(label, &seq(&[&bits(point)?])?))
}
fn read_public<T>(label: &str, pem: &[u8], parse: impl FnOnce(&[u8]) -> Result<T>) -> Result<T> {
    let data = decode(label, pem, 512)?;
    let mut seq = sequence(&data)?;
    let point = parse(seq.bits()?)?;
    seq.finish()?;
    Ok(point)
}

impl SignMaster {
    /// Export the signing master public key as an uncompressed PEM document.
    pub fn to_public_pem(&self) -> Result<Vec<u8>> {
        write_public(SIGN_PUBLIC, &self.public.to_uncompressed())
    }
    /// Export the signing master public key as a compressed-point PEM document.
    pub fn to_public_pem_compressed(&self) -> Result<Vec<u8>> {
        write_public(SIGN_PUBLIC, &self.public.to_compressed())
    }
    /// Import a public-only signing master key from PEM bytes.
    pub fn from_public_pem(pem: &[u8]) -> Result<Self> {
        Ok(Self {
            secret: None,
            base: Default::default(),
            public: read_public(SIGN_PUBLIC, pem, points::g2)?,
        })
    }
    /// Export the signing master key pair as a password-encrypted PKCS#8 PEM document.
    pub fn to_pem(&self, password: &[u8]) -> Result<Vec<u8>> {
        let private = unsigned(self.secret.as_ref().ok_or(Error::InvalidKey)?.as_ref())?;
        protect(
            SIGN_MASTER,
            password,
            &seq(&[&oid(SM9)?, &oid(SM9_SIGN)?])?,
            &private,
            &self.public.to_uncompressed(),
        )
    }
    /// Decrypt and import a signing master key pair from encrypted PEM bytes.
    pub fn from_pem(pem: &[u8], password: &[u8]) -> Result<Self> {
        unprotect(
            SIGN_MASTER,
            pem,
            password,
            &seq(&[&oid(SM9)?, &oid(SM9_SIGN)?])?,
            |inner| {
                let key = Self::from_scalar(master_scalar(inner)?);
                if key.public != points::g2(inner.bits()?)? {
                    return Err(Error::InvalidKey);
                }
                Ok(key)
            },
        )
        .map_err(|_| Error::Authentication)
    }
}

impl EncMaster {
    /// Export the encryption master public key as an uncompressed PEM document.
    pub fn to_public_pem(&self) -> Result<Vec<u8>> {
        write_public(ENC_PUBLIC, &self.public.to_uncompressed())
    }
    /// Export the encryption master public key as a compressed-point PEM document.
    pub fn to_public_pem_compressed(&self) -> Result<Vec<u8>> {
        write_public(ENC_PUBLIC, &self.public.to_compressed())
    }
    /// Import a public-only encryption master key from PEM bytes.
    pub fn from_public_pem(pem: &[u8]) -> Result<Self> {
        Ok(Self {
            secret: None,
            base: Default::default(),
            public: read_public(ENC_PUBLIC, pem, points::g1)?,
        })
    }
    /// Export the encryption master key pair as a password-encrypted PKCS#8 PEM document.
    pub fn to_pem(&self, password: &[u8]) -> Result<Vec<u8>> {
        let private = unsigned(self.secret.as_ref().ok_or(Error::InvalidKey)?.as_ref())?;
        protect(
            ENC_MASTER,
            password,
            &seq(&[&oid(SM9)?, &oid(SM9_ENC)?])?,
            &private,
            &self.public.to_uncompressed(),
        )
    }
    /// Decrypt and import an encryption master key pair from encrypted PEM bytes.
    pub fn from_pem(pem: &[u8], password: &[u8]) -> Result<Self> {
        unprotect(
            ENC_MASTER,
            pem,
            password,
            &seq(&[&oid(SM9)?, &oid(SM9_ENC)?])?,
            |inner| {
                let key = Self::from_scalar(master_scalar(inner)?);
                if key.public != points::g1(inner.bits()?)? {
                    return Err(Error::InvalidKey);
                }
                Ok(key)
            },
        )
        .map_err(|_| Error::Authentication)
    }
}

impl SignUser {
    /// Export the user signing key as a password-encrypted PKCS#8 PEM document.
    pub fn to_pem(&self, password: &[u8]) -> Result<Vec<u8>> {
        let encoded = Zeroizing::new(self.private.to_uncompressed());
        let private = Zeroizing::new(bits(encoded.as_ref())?);
        protect(
            SIGN_PRIVATE,
            password,
            &seq(&[&oid(SM9_SIGN)?])?,
            &private,
            &self.public.to_uncompressed(),
        )
    }
    /// Decrypt and import a user signing key from encrypted PEM bytes.
    pub fn from_pem(pem: &[u8], password: &[u8]) -> Result<Self> {
        unprotect(
            SIGN_PRIVATE,
            pem,
            password,
            &seq(&[&oid(SM9_SIGN)?])?,
            |inner| {
                let private = Zeroizing::new(points::g1(inner.bits()?)?);
                Ok(Self {
                    private,
                    base: Default::default(),
                    public: points::g2(inner.bits()?)?,
                })
            },
        )
        .map_err(|_| Error::Authentication)
    }
}
impl EncUser {
    /// Export the user decryption key as a password-encrypted PKCS#8 PEM document.
    pub fn to_pem(&self, password: &[u8]) -> Result<Vec<u8>> {
        let encoded = Zeroizing::new(self.private.to_uncompressed());
        let private = Zeroizing::new(bits(encoded.as_ref())?);
        protect(
            ENC_PRIVATE,
            password,
            &seq(&[&oid(SM9_ENC)?])?,
            &private,
            &self.public.to_uncompressed(),
        )
    }
    /// Decrypt and import a user decryption key from encrypted PEM bytes.
    pub fn from_pem(pem: &[u8], password: &[u8]) -> Result<Self> {
        unprotect(
            ENC_PRIVATE,
            pem,
            password,
            &seq(&[&oid(SM9_ENC)?])?,
            |inner| {
                let private = Zeroizing::new(points::g2(inner.bits()?)?);
                Ok(Self {
                    private,
                    base: Default::default(),
                    public: points::g1(inner.bits()?)?,
                })
            },
        )
        .map_err(|_| Error::Authentication)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SignContext;

    #[test]
    fn six_key_forms() -> Result<()> {
        let pass = "口令-test".as_bytes();
        let sign = SignMaster::generate()?;
        let pem = sign.to_pem(pass)?;
        let imported = SignMaster::from_pem(&pem, pass)?;
        assert!(SignMaster::from_pem(&pem, b"wrong").is_err());
        assert!(EncMaster::from_pem(&pem, pass).is_err());
        assert!(sign.to_pem(b"").is_err());
        assert!(sign.to_pem(b"x\0y").is_err());
        let user = SignUser::from_pem(&imported.extract(b"Alice")?.to_pem(pass)?, pass)?;
        let sig = SignContext::new().sign(&user)?;
        for pem in [sign.to_public_pem()?, sign.to_public_pem_compressed()?] {
            let public = SignMaster::from_public_pem(&pem)?;
            assert!(public.extract(b"Alice").is_err());
            assert!(public.to_pem(pass).is_err());
            assert!(SignContext::new().verify(&public, b"Alice", &sig)?);
        }
        let enc = EncMaster::generate()?;
        let imported = EncMaster::from_pem(&enc.to_pem(pass)?, pass)?;
        let user = EncUser::from_pem(&imported.extract(b"Bob")?.to_pem(pass)?, pass)?;
        for pem in [enc.to_public_pem()?, enc.to_public_pem_compressed()?] {
            let public = EncMaster::from_public_pem(&pem)?;
            assert!(public.extract(b"Bob").is_err());
            let ct = public.encrypt_legacy(b"Bob", b"sample")?;
            assert_eq!(user.decrypt_legacy(b"Bob", &ct)?, b"sample");
        }
        Ok(())
    }

    #[test]
    fn rejects_noncanonical_scalars_and_inconsistent_master() -> Result<()> {
        for data in [&[][..], &[0], &[128], &[0, 1], &[1; 33]] {
            let der = tlv(2, &[data])?;
            assert!(master_scalar(&mut Reader::new(&der)).is_err());
        }
        for data in [&[1][..], &[128], &[0x81; 32]] {
            let der = unsigned(data)?;
            let k = master_scalar(&mut Reader::new(&der))?;
            assert!(k.to_slice().ends_with(data));
        }
        let m = EncMaster::generate()?;
        let algorithm = seq(&[&oid(SM9)?, &oid(SM9_ENC)?])?;
        let bad = protect(
            ENC_MASTER,
            b"pass",
            &algorithm,
            &[2, 1, 1],
            &m.public.to_uncompressed(),
        )?;
        assert!(EncMaster::from_pem(&bad, b"pass").is_err());
        assert!(password_key(b"pass", b"salt", 1_000_001).is_err());
        assert!(password_key(b"pass", b"salt", 0).is_err());
        assert!(password_key(b"pass", b"", 1).is_err());
        assert!(EncMaster::from_public_pem(&vec![0; 16_385]).is_err());
        Ok(())
    }
}
