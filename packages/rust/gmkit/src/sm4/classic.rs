//! RustCrypto block modes. The Java plaintext padding policy only applies to ECB/CBC.
use super::{BLOCK_SIZE, KEY_SIZE, Mode, Options, Padding};
use crate::{Error, Result};
use sm4::{
    Sm4,
    cipher::{
        BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit, StreamCipher,
        block_padding::{NoPadding, Pkcs7, ZeroPadding},
    },
};
use zeroize::Zeroizing;

pub(super) fn process(
    key: &[u8; KEY_SIZE],
    input: &[u8],
    options: Options<'_>,
    decrypt: bool,
) -> Result<Vec<u8>> {
    if !options.aad.is_empty() {
        return Err(Error::InvalidInput);
    }
    if options.tag_len.is_some() {
        return Err(Error::InvalidTag);
    }
    let key = key.into();
    if options.mode == Mode::Ecb {
        if !options.iv.is_empty() {
            return Err(Error::InvalidIv);
        }
        return if decrypt {
            open(ecb::Decryptor::<Sm4>::new(key), options.padding, input)
        } else {
            seal(ecb::Encryptor::<Sm4>::new(key), options.padding, input)
        };
    }
    let iv = options.iv.try_into().map_err(|_| Error::InvalidIv)?;
    if options.mode == Mode::Cbc {
        return if decrypt {
            open(cbc::Decryptor::<Sm4>::new(key, iv), options.padding, input)
        } else {
            seal(cbc::Encryptor::<Sm4>::new(key, iv), options.padding, input)
        };
    }
    let mut buf = input.to_vec();
    match options.mode {
        Mode::Ctr => ctr::Ctr128BE::<Sm4>::new(key, iv)
            .try_apply_keystream(&mut buf)
            .map_err(|_| Error::InvalidLength)?,
        Mode::Cfb if decrypt => cfb_mode::Decryptor::<Sm4>::new(key, iv).decrypt(&mut buf),
        Mode::Cfb => cfb_mode::Encryptor::<Sm4>::new(key, iv).encrypt(&mut buf),
        Mode::Ofb => ofb::Ofb::<Sm4>::new(key, iv)
            .try_apply_keystream(&mut buf)
            .map_err(|_| Error::InvalidLength)?,
        _ => return Err(Error::InvalidInput),
    }
    Ok(buf)
}

fn seal(cipher: impl BlockModeEncrypt, padding: Padding, input: &[u8]) -> Result<Vec<u8>> {
    let rem = input.len() % BLOCK_SIZE;
    let pad = match padding {
        Padding::None if rem != 0 => return Err(Error::InvalidLength),
        Padding::None => 0,
        Padding::Zero if rem == 0 => 0,
        _ => BLOCK_SIZE - rem,
    };
    let size = input
        .len()
        .checked_add(pad)
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or(Error::InvalidLength)?;
    let mut out = vec![0; size];
    match padding {
        Padding::Pkcs7 => cipher.encrypt_padded_b2b::<Pkcs7>(input, &mut out),
        Padding::None => cipher.encrypt_padded_b2b::<NoPadding>(input, &mut out),
        Padding::Zero => cipher.encrypt_padded_b2b::<ZeroPadding>(input, &mut out),
    }
    .map_err(|_| Error::InvalidLength)?;
    Ok(out)
}

fn open(cipher: impl BlockModeDecrypt, padding: Padding, input: &[u8]) -> Result<Vec<u8>> {
    if !input.len().is_multiple_of(BLOCK_SIZE) {
        return Err(Error::InvalidLength);
    }
    // Do not leave an unpadded plaintext buffer behind if decryption fails.
    let mut out = Zeroizing::new(vec![0; input.len()]);
    let len = match padding {
        Padding::Pkcs7 => cipher.decrypt_padded_b2b::<Pkcs7>(input, &mut out),
        Padding::None => cipher.decrypt_padded_b2b::<NoPadding>(input, &mut out),
        Padding::Zero => cipher.decrypt_padded_b2b::<ZeroPadding>(input, &mut out),
    }
    .map_err(|_| Error::InvalidPadding)?
    .len();
    out.truncate(len);
    Ok(std::mem::take(&mut *out))
}
