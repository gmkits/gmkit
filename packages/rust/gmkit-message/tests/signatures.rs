use gmkit::{sm2, sm9};
use gmkit_message::{
    ContentInfo, Error, Family, Kind, der,
    envelope::{Receiver, Recipient},
    identity, inspect, oid, read_content,
    signed::*,
};

// Opaque, synthetic sequences test only the IMPLICIT containers.
const CREDENTIALS: &[u8] = b"\xa0\x05\x30\x03\x02\x01\x01";
const REVOCATIONS: &[u8] = b"\xa1\x05\x30\x03\x02\x01\x02";

fn check(signers: &[Signer<'_>], verifiers: &[Verifier<'_>], f: Family) {
    let msg = b"payload\0\xff";
    for detached in [true, false] {
        for attrs in [true, false] {
            let input = sign(signers, msg, detached, attrs).unwrap();
            let external = detached.then_some(msg.as_slice());
            assert_eq!(
                read_content(&input).unwrap(),
                (!detached).then_some(msg.as_slice())
            );
            assert_eq!(
                inspect(&input).unwrap(),
                (f, Kind::SignedData, f.version(Kind::SignedData))
            );
            assert_eq!(verify(verifiers, &input, external).unwrap(), msg);
            let attached = with_materials(&input, Some(CREDENTIALS), Some(REVOCATIONS)).unwrap();
            assert_eq!(with_materials(&attached, None, None).unwrap(), input);
            assert_eq!(
                verify_with_policy(verifiers, &attached, external, |doc| {
                    assert_eq!(doc.family, f);
                    assert_eq!(doc.identifiers().count(), signers.len());
                    assert_eq!(doc.credentials, Some(CREDENTIALS));
                    assert_eq!(doc.revocations, Some(REVOCATIONS));
                    false
                }),
                Ok(VerificationResult::Untrusted)
            );
            assert_eq!(
                verify_with_policy(verifiers, &input, external, |_| true),
                Ok(VerificationResult::Trusted)
            );
            assert_eq!(
                verify_with_policy(&verifiers[1..], &attached, external, |_| panic!(
                    "unexpected policy call"
                )),
                Ok(VerificationResult::InvalidSignature)
            );
            for invalid in [
                REVOCATIONS,
                b"\xa0\x00",
                b"\xa0\x02\x30\x00",
                b"\xa0\x03\x02\x01\x00",
            ] {
                assert!(with_materials(&input, Some(invalid), None).is_err());
            }
            assert!(verify(verifiers, &input, Some(b"other")).is_err());
            assert!(verify(&verifiers[1..], &input, external).is_err());
            if detached {
                assert!(verify(verifiers, &input, None).is_err());
            }
            let mut corrupted = input.clone();
            *corrupted.last_mut().unwrap() ^= 1;
            assert!(verify(verifiers, &corrupted, external).is_err());
            if attrs {
                let mut changed = input.clone();
                let digest = gmkit::sm3::digest(msg);
                let offsets: Vec<_> = changed
                    .windows(digest.len())
                    .enumerate()
                    .filter_map(|(i, bytes)| (bytes == digest).then_some(i))
                    .collect();
                assert_eq!(offsets.len(), signers.len());
                // The last signer's attribute must be checked even after the first digest matched.
                let start = *offsets.last().unwrap();
                changed[start] ^= 1;
                assert_eq!(
                    verify(verifiers, &changed, external),
                    Err(Error::Authentication)
                );
            }
            let mut different = input.clone();
            let pos = different
                .windows(oid::SM3_256.len())
                .position(|v| v == oid::SM3_256)
                .unwrap();
            different[pos + oid::SM3_256.len() - 1] = 2;
            assert_eq!(inspect(&different), Err(Error::Unsupported));
        }
    }
    assert!(sign(&[signers[0], signers[0]], msg, false, true).is_err());
}

// The high-level builder applies one attribute choice to every signer.
// Combine two single-signer encodings to exercise mixed inputs from peers.
fn check_mixed_attributes(
    signers: &[Signer<'_>],
    verifiers: &[Verifier<'_>],
) -> gmkit_message::Result<()> {
    fn split(der: &[u8]) -> gmkit_message::Result<(&[u8], &[u8])> {
        let body = ContentInfo::parse(der)?.body.unwrap();
        let mut fields = der::Reader::new(der::Reader::new(body).take(0x30)?);
        let all = fields.rest();
        fields.full(2)?; // version
        fields.full(0x31)?; // digestAlgorithms
        fields.full(0x30)?; // encapContentInfo
        let prefix = &all[..all.len() - fields.rest().len()];
        Ok((prefix, fields.take(0x31)?))
    }

    let data = b"mixed signers";
    let plain = sign(&signers[..1], data, true, false)?;
    let attributed = sign(&signers[1..], data, true, true)?;
    let (prefix, a) = split(&plain)?;
    let (other, b) = split(&attributed)?;
    assert_eq!(prefix, other);
    let body = der::seq(&[prefix, &der::set(&[a, b])?])?;
    let combined = ContentInfo {
        body: Some(&body),
        ..ContentInfo::parse(&plain)?
    }
    .encode()?;
    assert_eq!(verify(verifiers, &combined, Some(data))?, data);
    assert_eq!(
        verify(verifiers, &combined, Some(b"other")),
        Err(Error::Authentication)
    );
    Ok(())
}

#[test]
fn sm2_signers() {
    let a = sm2::PrivateKey::generate().unwrap();
    let b = sm2::PrivateKey::generate().unwrap();
    let (ap, bp) = (a.public_key(), b.public_key());
    let ia = identity::sm2(b"\x30\x00", 1).unwrap();
    let ib = identity::sm2(b"\x30\x00", 2).unwrap();
    let signers = [
        Signer::Sm2 {
            key: &a,
            id: b"",
            identifier: &ia,
        },
        Signer::Sm2 {
            key: &b,
            id: b"\xff",
            identifier: &ib,
        },
    ];
    let verifiers = [
        Verifier::Sm2 {
            key: &bp,
            id: b"\xff",
            identifier: &ib,
        },
        Verifier::Sm2 {
            key: &ap,
            id: b"",
            identifier: &ia,
        },
    ];
    check(&signers, &verifiers, Family::Sm2);
    check_mixed_attributes(&signers, &verifiers).unwrap();
    let encoded = sign_sm2(&a, b"", &ia, b"hello", false, true).unwrap();
    verify_sm2(&ap, b"", &ia, &encoded, None).unwrap();
    assert_eq!(
        verify_sm2(&ap, b"", &ib, &encoded, None),
        Err(Error::Authentication)
    );
    for identifier in [b"".as_slice(), b"x", b"\x30\x00"] {
        assert_eq!(
            verify_sm2(&ap, b"", identifier, &encoded, None),
            Err(Error::Invalid)
        );
        let bad = Verifier::Sm2Exact {
            key: &ap,
            id: b"",
            identifier,
        };
        assert_eq!(
            verify_with_policy(&[bad], &encoded, None, |_| unreachable!()),
            Err(Error::Invalid)
        );
    }
    assert_eq!(
        verify_sm2(&ap, &[0; 8192], &ia, &encoded, None),
        Err(Error::Invalid)
    );
    assert!(verify_sm2(&ap, b"wrong", &ia, &encoded, None).is_err());
    let sender = Recipient::Sm2 {
        identifier: &ib,
        public: &bp,
    };
    let receiver = Receiver::Sm2 {
        identifier: &ib,
        private: &b,
    };
    let doc = sign_and_seal(&signers, &[sender], 1, b"hello", true).unwrap();
    assert_eq!(
        open_signed(&verifiers, receiver, 1, &doc)
            .unwrap()
            .as_slice(),
        b"hello"
    );
    let bad = Verifier::Sm2 {
        key: &ap,
        id: b"",
        identifier: b"",
    };
    assert_eq!(
        open_signed(&[bad, verifiers[0]], receiver, 1, &doc),
        Err(Error::Invalid)
    );
    let bad_receiver = Receiver::Sm2 {
        identifier: b"",
        private: &b,
    };
    assert_eq!(
        open_signed(&verifiers, bad_receiver, 1, &doc),
        Err(Error::Invalid)
    );
    assert!(sign_and_seal(&signers, &[sender], 2, b"hello", true).is_err());
}
#[test]
fn sm9_signed_envelopes() {
    let id = b"\0\xff";
    let alice = identity::sm9(id, "20260101000000Z").unwrap();
    let bob = identity::sm9(b"Bob", "20260101000000Z").unwrap();
    let key = sm9::SignMaster::generate().unwrap();
    let user = key.extract(id).unwrap();
    assert!(sign_sm9(&user, &bob, b"hello", false, false).is_err());
    let signers = [Signer::Sm9 {
        key: &user,
        identifier: &alice,
    }];
    let verifiers = [Verifier::Sm9 {
        key: &key,
        identifier: &alice,
    }];
    check(&signers, &verifiers, Family::Sm9);
    let encoded = sign(&signers, b"hello", false, true).unwrap();
    assert_eq!(
        verify_sm9(&key, &bob, &encoded, None),
        Err(Error::Authentication)
    );
    assert_eq!(verify_sm9(&key, b"", &encoded, None), Err(Error::Invalid));
    let enc = sm9::EncMaster::generate().unwrap();
    let dec = enc.extract(b"Bob").unwrap();
    let sender = Recipient::Sm9Kem {
        identifier: &bob,
        master: &enc,
    };
    let receiver = Receiver::Sm9 {
        identifier: &bob,
        user: &dec,
    };
    for version in [1, 2] {
        for attrs in [false, true] {
            let doc = sign_and_seal(&signers, &[sender], version, b"hello", attrs).unwrap();
            let augmented = with_materials(&doc, Some(CREDENTIALS), Some(REVOCATIONS)).unwrap();
            assert_eq!(with_materials(&augmented, None, None).unwrap(), doc);
            let parts = SignedEnvelopeInfo::parse(&augmented).unwrap();
            assert_eq!(parts.credentials, Some(CREDENTIALS));
            assert_eq!(parts.revocations, Some(REVOCATIONS));
            assert_eq!(parts.version, version);
            assert_eq!(
                inspect(&doc).unwrap(),
                (Family::Sm9, Kind::SignedAndEnvelopedData, Some(version))
            );
            assert_eq!(
                open_signed(&verifiers, receiver, version, &augmented)
                    .unwrap()
                    .as_slice(),
                b"hello"
            );
            assert!(open_signed(&verifiers, receiver, 3 - version, &doc).is_err());
            let mut changed = doc;
            *changed.last_mut().unwrap() ^= 1;
            assert!(open_signed(&verifiers, receiver, version, &changed).is_err());
        }
    }
}
#[test]
fn duplicate_attributes_rejected() {
    let a = der::seq(&[oid::SM3, &der::set(&[&[5, 0]]).unwrap()]).unwrap();
    let encoded = der::set(&[&a, &a]).unwrap();
    assert_eq!(
        gmkit_message::attrs::validate(&encoded),
        Err(Error::Invalid)
    );
}

#[test]
fn explicit_empty_sm2_id_differs_from_default() {
    let key = sm2::PrivateKey::generate().unwrap();
    let public = key.public_key();
    let identifier = &identity::sm2(b"\x30\0", 1).unwrap();
    let signer = Signer::Sm2Exact {
        key: &key,
        id: b"",
        identifier,
    };
    let verifier = Verifier::Sm2Exact {
        key: &public,
        id: b"",
        identifier,
    };
    let doc = sign(&[signer], b"abc", false, true).unwrap();
    assert_eq!(verify(&[verifier], &doc, None).unwrap(), b"abc");
    assert!(verify_sm2(&public, b"", identifier, &doc, None).is_err());
    let legacy = sign_sm2(&key, b"", identifier, b"abc", false, false).unwrap();
    verify_sm2(&public, sm2::DEFAULT_USER_ID, identifier, &legacy, None).unwrap();
    assert!(verify(&[verifier], &legacy, None).is_err());
}
