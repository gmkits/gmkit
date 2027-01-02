use super::*;
use hex_literal::hex;

const KEY: [u8; KEY_SIZE] = hex!("0123456789abcdeffedcba9876543210");
const IV: [u8; BLOCK_SIZE] = hex!("000102030405060708090a0b0c0d0e0f");

#[test]
fn standard_one_block_vector() -> Result<()> {
    let options = Options {
        padding: Padding::None,
        ..Options::default()
    };
    let ciphertext = hex!("681edf34d206965e86b3e94f536e4246");
    assert_eq!(encrypt(&KEY, &KEY, options)?.ciphertext, ciphertext);
    assert_eq!(decrypt(&KEY, &ciphertext, None, options)?, KEY);
    Ok(())
}

#[test]
fn block_padding_matches_java() -> Result<()> {
    for (mode, iv) in [(Mode::Ecb, &[][..]), (Mode::Cbc, IV.as_slice())] {
        let options = Options {
            mode,
            iv,
            ..Options::default()
        };
        for len in [0, 1, 15, 16, 17, 32] {
            let message = vec![0x42; len];
            let encrypted = encrypt(&KEY, &message, options)?;
            assert_eq!(encrypted.ciphertext.len(), (len / 16 + 1) * 16);
            assert_eq!(
                decrypt(&KEY, &encrypted.ciphertext, None, options)?,
                message
            );
            let zero = Options {
                padding: Padding::Zero,
                ..options
            };
            let encrypted = encrypt(&KEY, &message, zero)?;
            assert_eq!(encrypted.ciphertext.len(), len.next_multiple_of(16));
            assert_eq!(decrypt(&KEY, &encrypted.ciphertext, None, zero)?, message);
            let raw = Options {
                padding: Padding::None,
                ..options
            };
            if len % 16 == 0 {
                assert_eq!(encrypt(&KEY, &message, raw)?, encrypted);
                assert_eq!(decrypt(&KEY, &encrypted.ciphertext, None, raw)?, message);
            } else {
                assert_eq!(encrypt(&KEY, &message, raw), Err(Error::InvalidLength));
            }
        }
        // Java ZERO removes all terminal zero bytes, even across multiple blocks.
        let zero = Options {
            padding: Padding::Zero,
            ..options
        };
        let encrypted = encrypt(&KEY, &[0; 32], zero)?;
        assert_eq!(decrypt(&KEY, &encrypted.ciphertext, None, zero)?, b"");
        assert_eq!(
            decrypt(&KEY, &encrypted.ciphertext, None, options),
            Err(Error::InvalidPadding)
        );
        assert_eq!(
            decrypt(&KEY, &[0; 15], None, options),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            decrypt(&KEY, &[], None, options),
            Err(Error::InvalidPadding)
        );
    }
    Ok(())
}

#[test]
fn stream_modes_ignore_padding_and_keep_trailing_zeros() -> Result<()> {
    for mode in [Mode::Ctr, Mode::Cfb, Mode::Ofb] {
        let options = Options {
            mode,
            iv: &IV,
            ..Options::default()
        };
        let message = [0; 35];
        let encrypted = encrypt(&KEY, &message, options)?;
        assert_eq!(encrypted.ciphertext.len(), message.len());
        assert_eq!(encrypted.tag, None);
        let zero = Options {
            padding: Padding::Zero,
            ..options
        };
        assert_eq!(decrypt(&KEY, &encrypted.ciphertext, None, zero)?, message);
    }
    Ok(())
}

#[test]
fn reject_key_iv_and_incompatible_parameters() {
    let base = Options::default();
    assert_eq!(encrypt(&KEY[..15], &[], base), Err(Error::InvalidKey));
    assert_eq!(decrypt(&[0; 17], &[], None, base), Err(Error::InvalidKey));
    assert_eq!(
        encrypt(&KEY, &[], Options { iv: &IV, ..base }),
        Err(Error::InvalidIv)
    );
    for mode in [Mode::Cbc, Mode::Ctr, Mode::Cfb, Mode::Ofb] {
        let options = Options { mode, ..base };
        for iv in [&[][..], &IV[..15], &[0; 17]] {
            assert_eq!(
                encrypt(&KEY, &[], Options { iv, ..options }),
                Err(Error::InvalidIv)
            );
        }
        let options = Options { iv: &IV, ..options };
        assert_eq!(
            encrypt(
                &KEY,
                &[],
                Options {
                    aad: b"a",
                    ..options
                }
            ),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            encrypt(
                &KEY,
                &[],
                Options {
                    tag_len: Some(16),
                    ..options
                }
            ),
            Err(Error::InvalidTag)
        );
        assert_eq!(
            decrypt(&KEY, &[], Some(&IV), options),
            Err(Error::InvalidTag)
        );
    }
}

#[test]
fn aead_parameter_matrix_and_tag_policy() -> Result<()> {
    for (mode, nonce_range, tags) in [
        (Mode::Gcm, 12..=16, &[12, 13, 14, 15, 16][..]),
        (Mode::Ccm, 7..=13, &[4, 6, 8, 10, 12, 14, 16][..]),
    ] {
        for n in 0..=17 {
            for t in (0..=17).chain([usize::MAX]) {
                let nonce = [n as u8; 17];
                let options = Options {
                    mode,
                    iv: &nonce[..n],
                    aad: b"record",
                    tag_len: Some(t),
                    ..Options::default()
                };
                let key = [t as u8; KEY_SIZE];
                let sealed = encrypt(&key, b"message", options);
                if !nonce_range.contains(&n) {
                    assert_eq!(sealed, Err(Error::InvalidIv));
                } else if !tags.contains(&t) {
                    assert_eq!(sealed, Err(Error::InvalidTag));
                    assert_eq!(
                        decrypt(&key, b"", Some(&[]), options),
                        Err(Error::InvalidTag)
                    );
                } else {
                    let sealed = sealed?;
                    let tag = sealed.tag.unwrap();
                    assert_eq!(tag.len(), t);
                    // JCA outputs from Bouncy Castle 1.87 for the unusual lengths
                    // below. Check ciphertext and tag as one Java doFinal output.
                    match (mode, n, t) {
                        (Mode::Gcm, 16, 15) => assert_eq!(
                            [&sealed.ciphertext[..], &tag].concat(),
                            hex!("fe0d0926876f40e2a5613da5b539e82a6fe75dd4724b")
                        ),
                        (Mode::Ccm, 13, 6) => assert_eq!(
                            [&sealed.ciphertext[..], &tag].concat(),
                            hex!("2ce5d6868ac595e0fa4924e935")
                        ),
                        _ => (),
                    }
                    assert_eq!(
                        decrypt(&key, &sealed.ciphertext, Some(&tag), options)?,
                        b"message"
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn aead_rejects_missing_tag_truncation_and_tampering() -> Result<()> {
    for options in [
        Options::gcm(&IV[..12], b"aad"),
        Options::ccm(&IV[..12], b"aad"),
    ] {
        let mut sealed = encrypt(&KEY, b"auth", options)?;
        let mut tag = sealed.tag.unwrap();
        let ciphertext = &mut sealed.ciphertext;
        for wrong in [None, Some(&[][..]), Some(&tag[..12]), Some(&[0; 17][..])] {
            assert_eq!(
                decrypt(&KEY, ciphertext, wrong, options),
                Err(Error::InvalidTag)
            );
        }
        let other = Options {
            aad: b"bad",
            ..options
        };
        assert_eq!(
            decrypt(&KEY, ciphertext, Some(&tag), other),
            Err(Error::AuthenticationFailed)
        );
        tag[0] ^= 1;
        assert_eq!(
            decrypt(&KEY, ciphertext, Some(&tag), options),
            Err(Error::AuthenticationFailed)
        );
        tag[0] ^= 1;
        ciphertext[0] ^= 1;
        assert_eq!(
            decrypt(&KEY, ciphertext, Some(&tag), options),
            Err(Error::AuthenticationFailed)
        );
    }
    Ok(())
}

#[test]
fn ccm_length_octets_bound_both_directions() {
    let options = Options::ccm(&IV[..13], b"");
    let over = vec![1; 65536];
    assert_eq!(encrypt(&KEY, &over, options), Err(Error::InvalidLength));
    assert_eq!(
        decrypt(&KEY, &over, Some(&IV), options),
        Err(Error::InvalidLength)
    );
    assert!(encrypt(&KEY, &over[..65535], options).is_ok());
}
