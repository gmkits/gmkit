//! Shared SM4 padding and block modes for encrypted PEM and IBE.
use crate::{Error, Result};
use sm4::{
    Sm4,
    cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyInit, KeyIvInit, block_padding::Pkcs7},
};
use zeroize::Zeroizing;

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
