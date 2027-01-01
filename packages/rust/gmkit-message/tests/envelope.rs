use gmkit::{sm2, sm4, sm9};
use gmkit_message::{
    ContentInfo, Error,
    Family::{self, Sm2, Sm9},
    Kind, Result, der,
    envelope::*,
    identity, oid,
};

const WHEN: &str = "20260101000000Z";

#[test]
fn tag_bindings_are_schema_specific() -> Result<()> {
    for family in [Sm2, Sm9] {
        let info = EncryptedContentInfo {
            family,
            content_type: Kind::Data,
            cipher: Cipher::Sm4Gcm {
                nonce: &[7; 12],
                tag_len: 16,
            },
            ciphertext: Some(b"cipher"),
            shared_info1: Some(b"first"),
            shared_info2: Some(b"second"),
        };
        let bytes = info.to_der()?;
        let mut s = der::Reader::new(der::Reader::new(&bytes).take(0x30)?);
        assert_eq!(s.full(6)?, family.oid(Kind::Data));
        let mut alg = der::Reader::new(s.take(0x30)?);
        assert_eq!(alg.full(6)?, oid::SM4_GCM);
        let mut params = der::Reader::new(alg.take(0x30)?);
        assert_eq!(params.take(4)?, &[7; 12]);
        assert_eq!(params.byte_int()?, 16);
        params.finish()?;
        alg.finish()?;
        let fields = if family == Sm2 {
            [b"cipher".as_slice(), b"first", b"second"]
        } else {
            [b"first".as_slice(), b"second", b"cipher"]
        };
        for (tag, expected) in [0x80, 0x81, 0x82].into_iter().zip(fields) {
            assert_eq!(s.take(tag)?, expected);
        }
        s.finish()?;
        assert_eq!(EncryptedContentInfo::from_der(family, &bytes)?, info);
        for ciphertext in [None, Some([].as_slice()), Some(b"text".as_slice())] {
            let minimal = EncryptedContentInfo {
                ciphertext,
                shared_info1: None,
                shared_info2: None,
                ..info
            };
            let wire = minimal.to_der()?;
            assert_eq!(EncryptedContentInfo::from_der(family, &wire)?, minimal);
        }
    }
    Ok(())
}

#[test]
fn encrypted_data_keeps_keys_external() -> Result<()> {
    let key = sm4::generate_key()?;
    for family in [Sm2, Sm9] {
        for message in [b"".as_slice(), b"1234567890123456", b"one\0two"] {
            let der = encrypt(family, key.as_slice(), message)?;
            let view = Envelope::from_der(&der)?;
            assert_eq!(view.kind, Kind::EncryptedData);
            assert!(view.recipients.is_none() && view.mac.is_none());
            assert!(matches!(view.content.cipher, Cipher::Sm4Cbc{iv} if iv.len()==16));
            assert_eq!(view.to_der()?, der);
            assert_eq!(decrypt(&der, key.as_slice())?.as_slice(), message);
            for len in [0, 15, 17] {
                let bad_key = &[0; 17][..len];
                assert_eq!(encrypt(family, bad_key, message), Err(Error::Invalid));
                assert_eq!(decrypt(&der, bad_key), Err(Error::Invalid));
            }
        }
    }
    Ok(())
}

#[test]
fn low_level_extensions_do_not_change_high_level_decryption() -> Result<()> {
    let key = sm4::generate_key()?;
    for family in [Sm2, Sm9] {
        let original = encrypt(family, key.as_slice(), b"attached")?;
        let mut view = Envelope::from_der(&original)?;
        let data = view.content;
        for content in [
            EncryptedContentInfo {
                shared_info1: Some(b""),
                ..data
            },
            EncryptedContentInfo {
                shared_info2: Some(b"second"),
                ..data
            },
            EncryptedContentInfo {
                content_type: Kind::DigestedData,
                ..data
            },
            EncryptedContentInfo {
                ciphertext: None,
                ..data
            },
        ] {
            view.content = content;
            let wire = view.to_der()?;
            assert_eq!(Envelope::from_der(&wire)?.content, content);
            assert_eq!(decrypt(&wire, key.as_slice()), Err(Error::Unsupported));
        }
    }
    Ok(())
}

fn recipients(input: &[u8]) -> Result<der::Reader<'_>> {
    let set = Envelope::from_der(input)?
        .recipients
        .ok_or(Error::Invalid)?;
    Ok(der::Reader::new(der::Reader::new(set).take(0x31)?))
}

#[test]
fn sm2_multi_recipient_key_is_an_octet_wrapped_der_cipher() -> Result<()> {
    let alice = sm2::PrivateKey::generate()?;
    let bob = sm2::PrivateKey::generate()?;
    let id1 = identity::sm2(b"\x30\0", 1)?;
    let id2 = identity::sm2(b"\x30\0", 2)?;
    let a = Recipient::Sm2 {
        identifier: &id1,
        public: &alice.public_key(),
    };
    let b = Recipient::Sm2 {
        identifier: &id2,
        public: &bob.public_key(),
    };
    let to_a = Receiver::Sm2 {
        identifier: &id1,
        private: &alice,
    };
    let to_b = Receiver::Sm2 {
        identifier: &id2,
        private: &bob,
    };
    let wrong_key = Receiver::Sm2 {
        identifier: &id1,
        private: &bob,
    };
    assert!(seal(Sm2, &[], b"").is_err());
    assert!(seal(Sm2, &[a, a], b"").is_err());
    assert!(seal(Sm9, &[a], b"").is_err());
    let plain = b"attendees";
    let ordinary = seal(Sm2, &[b, a], plain)?;
    let auth = seal_auth(Sm2, &[a, b], plain)?;
    for key in [to_a, to_b] {
        assert_eq!(open(&ordinary, key)?.as_slice(), plain);
        assert_eq!(open_auth(&auth, key)?.as_slice(), plain);
    }
    assert!(open_auth(&ordinary, to_a).is_err());
    assert!(open(&auth, to_b).is_err());
    assert_eq!(open_auth(&auth, wrong_key), Err(Error::Authentication));
    for message in [&ordinary, &auth] {
        assert_eq!(Envelope::from_der(message)?.to_der()?, *message);
        let mut set = recipients(message)?;
        for _ in 0..2 {
            let mut recipient = der::Reader::new(set.take(0x30)?);
            assert_eq!(recipient.byte_int()?, 1);
            recipient.take(0x30)?;
            assert_eq!(recipient.take(0x30)?, oid::SM2_ENCRYPTION);
            let wrapped = recipient.take(4)?;
            let raw = sm2::ciphertext_from_der(wrapped, sm2::CipherMode::C1C3C2)?;
            assert_eq!(raw.len(), 113);
            recipient.finish()?;
        }
        set.finish()?;
    }
    Ok(())
}

fn attribute(value: u8) -> Result<Vec<u8>> {
    let values = der::set(&[&der::integer(value)?])?;
    let attr = der::seq(&[b"\x06\x02\x2a\x03", &values])?;
    Ok(der::set(&[&attr])?)
}

#[test]
fn authenticated_attrs_are_aad_and_caller_policy_is_independent() -> Result<()> {
    let key = sm2::PrivateKey::generate()?;
    let id = identity::sm2(b"\x30\0", 1)?;
    let a = Recipient::Sm2 {
        identifier: &id,
        public: &key.public_key(),
    };
    let r = Receiver::Sm2 {
        identifier: &id,
        private: &key,
    };
    let expected = attribute(1)?;
    let changed = attribute(2)?;
    for (mode, tag_len) in [(AuthMode::Gcm, 12), (AuthMode::Ccm, 8)] {
        let opts = AuthOptions {
            mode,
            tag_len,
            auth_attrs: Some(&expected),
        };
        let wire = seal_auth_with(Sm2, &[a], b"", opts)?;
        let mut env = Envelope::from_der(&wire)?;
        assert_eq!(env.content.ciphertext, Some([].as_slice()));
        assert_eq!(env.auth_attrs.as_deref(), Some(expected.as_slice()));
        assert_eq!(env.mac.map(<[u8]>::len), Some(usize::from(tag_len)));
        assert!(open_auth_with(&wire, r, opts)?.is_empty());
        assert!(open_auth(&wire, r).is_err());
        env.unprotected_attrs = Some(changed.clone());
        assert!(open_auth_with(&env.to_der()?, r, opts)?.is_empty());
        env.auth_attrs = Some(changed.clone());
        let changed_opts = AuthOptions {
            auth_attrs: Some(&changed),
            ..opts
        };
        assert_eq!(
            open_auth_with(&env.to_der()?, r, changed_opts),
            Err(Error::Authentication)
        );
        env.mac = Some(&[0; 5]);
        assert!(env.to_der().is_err());
        assert!(seal_auth_with(Sm2, &[a], b"", AuthOptions { tag_len: 3, ..opts }).is_err());
    }
    Ok(())
}

#[test]
fn sm9_direct_kem_uses_a_single_key_blob() -> Result<()> {
    let master = sm9::EncMaster::generate()?;
    let raw_id = b"Alice\0\xff";
    let alice = master.extract(raw_id)?;
    let id = identity::sm9(raw_id, WHEN)?;
    let kem = Recipient::Sm9Kem {
        identifier: &id,
        master: &master,
    };
    let r = Receiver::Sm9 {
        identifier: &id,
        user: &alice,
    };
    let bob = identity::sm9(b"Bob", WHEN)?;
    let ibe = Recipient::Sm9Ibe {
        identifier: &bob,
        master: &master,
    };
    assert!(seal_auth(Sm9, &[kem, ibe], b"x").is_err());
    let wire = seal_auth(Sm9, &[kem], b"kem")?;
    assert_eq!(open_auth(&wire, r)?.as_slice(), b"kem");
    let mut set = recipients(&wire)?;
    let mut info = der::Reader::new(set.take(0x30)?);
    set.finish()?;
    assert_eq!(info.byte_int()?, 2);
    assert_eq!(info.full(0x30)?, id);
    assert_eq!(info.take(0x30)?, oid::SM9_KEM);
    let c = sm9::kem_from_der(info.full(3)?)?;
    info.finish()?;
    let secret = alice.decapsulate(raw_id, &c, 16)?;
    let mut view = Envelope::from_der(&wire)?;
    let Cipher::Sm4Gcm { nonce, tag_len: 16 } = view.content.cipher else {
        return Err(Error::Invalid);
    };
    assert_eq!(
        sm4::decrypt(
            &secret,
            view.content.ciphertext.unwrap(),
            view.mac,
            sm4::Options::gcm(nonce, b"")
        )?,
        b"kem"
    );
    view.content.ciphertext = Some(b"new");
    assert_eq!(open_auth(&view.to_der()?, r), Err(Error::Authentication));
    Ok(())
}

#[test]
fn sm9_multi_recipient_ibe_and_direct_encrypted_data() -> Result<()> {
    let master = sm9::EncMaster::generate()?;
    let a = master.extract(b"Alice")?;
    let b = master.extract(b"Bob")?;
    let id1 = identity::sm9(b"Alice", WHEN)?;
    let id2 = identity::sm9(b"Bob", WHEN)?;
    let members = [
        Recipient::Sm9Ibe {
            identifier: &id2,
            master: &master,
        },
        Recipient::Sm9Ibe {
            identifier: &id1,
            master: &master,
        },
    ];
    let wire = seal_auth(Sm9, &members, b"many")?;
    for (id, user) in [(&id1, &a), (&id2, &b)] {
        let key = Receiver::Sm9 {
            identifier: id,
            user,
        };
        assert_eq!(open_auth(&wire, key)?.as_slice(), b"many");
    }
    let encrypted = encrypt_sm9(&master, &id1, b"one")?;
    assert_eq!(decrypt_sm9(&a, &id1, &encrypted)?.as_slice(), b"one");
    assert_eq!(
        decrypt_sm9(&b, &id2, &encrypted),
        Err(Error::Authentication)
    );
    assert!(decrypt(&encrypted, &[0; 16]).is_err());
    let view = Envelope::from_der(&encrypted)?;
    assert_eq!(view.content.cipher, Cipher::Sm9Xor);
    assert_eq!(view.to_der()?, encrypted);
    Ok(())
}

fn message(f: Family, kind: Kind, body: &[u8]) -> Result<Vec<u8>> {
    ContentInfo {
        family: f,
        kind,
        body: Some(body),
    }
    .encode()
}

#[test]
fn inconsistent_versions_choices_and_tag_lengths_fail() -> Result<()> {
    let key = sm9::EncMaster::generate()?;
    let identifier = identity::sm9(b"Alice", WHEN)?;
    let kem = Recipient::Sm9Kem {
        identifier: &identifier,
        master: &key,
    };
    let wire = seal_auth(Sm9, &[kem], b"text")?;
    let view = Envelope::from_der(&wire)?;
    let version = der::integer(2)?;
    let set = view.recipients.unwrap();
    let eci = view.content.to_der()?;
    let mac = der::octets(view.mac.unwrap())?;
    for malformed in [
        der::seq(&[&der::integer(1)?, set, &eci, &mac])?,
        der::seq(&[&version, &der::set(&[])?, &eci, &mac])?,
        der::seq(&[&version, set, &eci, &der::octets(&[0; 12])?])?,
        der::seq(&[&version, set, &eci])?,
        der::seq(&[&version, set, &eci, &mac, &mac])?,
    ] {
        assert!(Envelope::from_der(&message(Sm9, Kind::AuthEnvelopedData, &malformed)?).is_err());
    }
    let mut set = recipients(&wire)?;
    let mut info = der::Reader::new(set.take(0x30)?);
    info.byte_int()?;
    info.full(0x30)?;
    info.full(0x30)?;
    let point = info.full(3)?;
    let wrong = der::seq(&[&version, &identifier, &der::seq(&[oid::SM9_XOR])?, point])?;
    let body = der::seq(&[&version, &der::set(&[&wrong])?, &eci, &mac])?;
    assert!(Envelope::from_der(&message(Sm9, Kind::AuthEnvelopedData, &body)?).is_err());
    Ok(())
}

#[test]
fn gbt35275_a2_and_a4_preserve_public_der_fields() -> Result<()> {
    // Published structures are public; no content key or decryption is assumed.
    let a2 = include_bytes!("../../../../vectors/messages/sm2-a2.der");
    let a4 = include_bytes!("../../../../vectors/messages/sm2-a4.der");
    for (bytes, kind, length) in [
        (a2.as_slice(), Kind::EnvelopedData, 16),
        (a4.as_slice(), Kind::EncryptedData, 32),
    ] {
        let view = Envelope::from_der(bytes)?;
        assert_eq!(view.kind, kind);
        assert_eq!(view.content.family, Sm2);
        assert!(matches!(view.content.cipher,Cipher::Sm4Cbc{iv} if iv.len()==16));
        assert_eq!(view.content.ciphertext.unwrap().len(), length);
        assert_eq!(view.to_der()?, bytes);
    }
    let mut infos = recipients(a2)?;
    let mut info = der::Reader::new(infos.take(0x30)?);
    infos.finish()?;
    assert_eq!(info.byte_int()?, 1);
    info.take(0x30)?;
    let mut algorithm = der::Reader::new(info.take(0x30)?);
    assert_eq!(algorithm.full(6)?, oid::SM2_ENCRYPTION);
    assert!(algorithm.take(5)?.is_empty());
    algorithm.finish()?;
    assert_eq!(info.take(4)?.len(), 122);
    info.finish()?;
    Ok(())
}

#[test]
fn sm9_signature_inputs_match_section_ten_independently_of_open() -> Result<()> {
    use gmkit_message::signed::{Signer, sign_and_seal};
    let master = sm9::SignMaster::generate()?;
    let signer_key = master.extract(b"Alice")?;
    let alice = identity::sm9(b"Alice", WHEN)?;
    let bob = identity::sm9(b"Bob", WHEN)?;
    let encryption = sm9::EncMaster::generate()?;
    let recipient = Recipient::Sm9Kem {
        identifier: &bob,
        master: &encryption,
    };
    let signer = Signer::Sm9 {
        identifier: &alice,
        key: &signer_key,
    };
    let plaintext = b"signed content";
    for version in [1, 2] {
        let wire = sign_and_seal(&[signer], &[recipient], version, plaintext, false)?;
        let ci = ContentInfo::parse(&wire)?;
        let mut fields = der::Reader::new(der::Reader::new(ci.body.unwrap()).take(0x30)?);
        assert_eq!(fields.byte_int()?, version);
        let recipients = fields.full(0x31)?;
        fields.full(0x31)?;
        let encrypted = fields.full(0x30)?;
        let mut signers = der::Reader::new(fields.take(0x31)?);
        fields.finish()?;
        let mut info = der::Reader::new(signers.take(0x30)?);
        signers.finish()?;
        assert_eq!(info.byte_int()?, 2);
        assert_eq!(info.full(0x30)?, alice);
        info.full(0x30)?;
        assert_eq!(info.take(0x30)?, oid::SM9_SIGNATURE);
        let signature = info.full(0x30)?;
        info.finish()?;
        let mut verify = sm9::SignContext::new();
        if version == 1 {
            verify.update(plaintext)?;
        } else {
            verify.update(recipients)?;
            verify.update(encrypted)?;
        }
        assert!(verify.verify(&master, b"Alice", signature)?);
    }
    Ok(())
}
