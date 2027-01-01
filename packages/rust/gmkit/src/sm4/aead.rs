//! Use dedicated SM4-GCM and SM4-CCM implementations. The wire tag stays separate.
use super::{Ciphertext, KEY_SIZE, Mode, Options};
use crate::{Error, Result};
use gmcrypto_core::sm4::{GcmTagLen, mode_ccm, mode_gcm};

fn tag_length(options: Options<'_>, len: usize) -> Result<usize> {
    let n = options.iv.len();
    let t = options.tag_len.unwrap_or(16);
    match options.mode {
        Mode::Gcm => {
            if !(12..=16).contains(&n) {
                return Err(Error::InvalidIv);
            }
            if !(12..=16).contains(&t) {
                return Err(Error::InvalidTag);
            }
            if len as u64 > (1u64 << 36) - 32 || options.aad.len() as u64 > u64::MAX / 8 {
                return Err(Error::InvalidLength);
            }
        }
        Mode::Ccm => {
            if !(7..=13).contains(&n) {
                return Err(Error::InvalidIv);
            }
            if !(4..=16).contains(&t) || !t.is_multiple_of(2) {
                return Err(Error::InvalidTag);
            }
            // The CCM message length occupies 15 - n bytes. Check before allocating
            // the combined buffer, including on 32-bit WebAssembly targets.
            if (len as u128) >= 1u128 << (8 * (15 - n)) || len > isize::MAX as usize - t {
                return Err(Error::InvalidLength);
            }
        }
        _ => return Err(Error::InvalidInput),
    }
    Ok(t)
}

pub(super) fn encrypt(
    key: &[u8; KEY_SIZE],
    data: &[u8],
    options: Options<'_>,
) -> Result<Ciphertext> {
    let length = tag_length(options, data.len())?;
    let (ciphertext, tag) = match options.mode {
        Mode::Gcm => mode_gcm::encrypt_with_tag_len(
            key,
            options.iv,
            options.aad,
            data,
            GcmTagLen::new(length).ok_or(Error::InvalidTag)?,
        )
        .ok_or(Error::InvalidLength)?,
        Mode::Ccm => {
            let mut combined = mode_ccm::encrypt(key, options.iv, options.aad, data, length)
                .ok_or(Error::InvalidLength)?;
            let tag = combined.split_off(data.len());
            (combined, tag)
        }
        _ => return Err(Error::InvalidInput),
    };
    Ok(Ciphertext {
        ciphertext,
        tag: Some(tag),
    })
}

pub(super) fn decrypt(
    key: &[u8; KEY_SIZE],
    data: &[u8],
    tag: &[u8],
    options: Options<'_>,
) -> Result<Vec<u8>> {
    let length = tag_length(options, data.len())?;
    if tag.len() != length {
        return Err(Error::InvalidTag);
    }
    match options.mode {
        Mode::Gcm => mode_gcm::decrypt_with_tag_len(key, options.iv, options.aad, data, tag),
        Mode::Ccm => {
            let combined = [data, tag].concat();
            mode_ccm::decrypt(key, options.iv, options.aad, &combined, length)
        }
        _ => return Err(Error::InvalidInput),
    }
    .ok_or(Error::AuthenticationFailed)
}
