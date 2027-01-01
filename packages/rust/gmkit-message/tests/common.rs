use gmkit_message::*;

#[test]
fn message_kind_codes_match_v1_abi() {
    for (kind, code) in [
        (Kind::Data, 1),
        (Kind::SignedData, 2),
        (Kind::EnvelopedData, 3),
        (Kind::SignedAndEnvelopedData, 4),
        (Kind::EncryptedData, 5),
        (Kind::KeyAgreementInfo, 6),
        (Kind::DigestedData, 7),
        (Kind::AuthEnvelopedData, 8),
    ] {
        assert_eq!(kind as u8, code, "{kind:?}");
        assert_eq!(Kind::ALL[usize::from(code - 1)], kind);
    }
}

#[test]
fn every_registered_oid_matches_public_table() {
    let rows = include_str!("../../../../vectors/messages/oid.csv")
        .lines()
        .skip(1);
    assert_eq!(rows.clone().count(), oid::REGISTRY.len());
    for (row, oid) in rows.zip(oid::REGISTRY) {
        let hex = oid.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(row.rsplit(',').next(), Some(hex.as_str()));
        der::validate(oid).unwrap();
    }
    for (family, standard, other) in [
        (Family::Sm2, "35275-2026", Family::Sm9),
        (Family::Sm9, "47471-2026", Family::Sm2),
    ] {
        let rows = include_str!("../../../../vectors/messages/oid.csv")
            .lines()
            .filter(|line| line.starts_with(standard));
        assert_eq!(rows.clone().count(), Kind::ALL.len());
        for kind in Kind::ALL {
            let prefix = format!("{standard},{kind:?},");
            let row = rows.clone().find(|line| line.starts_with(&prefix)).unwrap();
            let oid = family.oid(kind);
            let hex = oid.iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(row.rsplit(',').next(), Some(hex.as_str()), "{prefix}");
            assert_eq!(family.kind(oid), Ok(kind));
            assert_eq!(other.kind(oid), Err(Error::Unsupported));
        }
    }
}
#[test]
fn official_digest_and_public_signatures() {
    let der = include_bytes!("../../../../vectors/messages/sm9-b6.der");
    assert_eq!(digest(Family::Sm9, b"abc", false).unwrap(), der);
    verify_digest(der, None).unwrap();
    let key = gmkit::sm2::PublicKey::from_spki_der(include_bytes!(
        "../../../../vectors/messages/sm2-a1-spki.der"
    ))
    .unwrap();
    assert!(
        key.verify(
            include_bytes!("../../../../vectors/messages/sm2-a1-message.bin"),
            b"",
            include_bytes!("../../../../vectors/messages/sm2-a1-sig.der"),
            gmkit::sm2::SignatureFormat::Der
        )
        .unwrap()
    );
    let master = gmkit::sm9::SignMaster::from_public_pem(include_bytes!(
        "../../../../vectors/messages/sm9-b1-public.pem"
    ))
    .unwrap();
    let mut ctx = gmkit::sm9::SignContext::new();
    ctx.update(b"Hello World!").unwrap();
    assert!(
        ctx.verify(
            &master,
            b"alice@example.com",
            include_bytes!("../../../../vectors/messages/sm9-b1-sig.der")
        )
        .unwrap()
    );
}
#[test]
fn attached_and_detached_are_distinct() {
    for f in [Family::Sm2, Family::Sm9] {
        let absent = ContentInfo {
            family: f,
            kind: Kind::Data,
            body: None,
        }
        .encode()
        .unwrap();
        assert!(read_data(&absent).is_err());
        for payload in [&b""[..], b"\x00\xff", &[5; 1024]] {
            assert_eq!(read_data(&data(f, payload).unwrap()).unwrap(), (f, payload));
            let attached = digest(f, payload, false).unwrap();
            verify_digest(&attached, None).unwrap();
            assert!(verify_digest(&attached, Some(payload)).is_err());
            let detached = digest(f, payload, true).unwrap();
            verify_digest(&detached, Some(payload)).unwrap();
            assert_eq!(
                verify_digest(&detached, Some(b"other")),
                Err(Error::Authentication)
            );
            assert!(verify_digest(&detached, None).is_err());
            let mut broken = attached.clone();
            *broken.last_mut().unwrap() ^= 1;
            assert_eq!(verify_digest(&broken, None), Err(Error::Authentication));
            let mut trailing = attached.clone();
            trailing.push(0);
            assert!(ContentInfo::parse(&trailing).is_err());
            for i in 0..attached.len() {
                assert!(ContentInfo::parse(&attached[..i]).is_err());
            }
        }
    }
}

#[test]
fn legacy_ber_is_explicit_and_scoped() {
    for normal in [
        data(Family::Sm2, b"\0\0").unwrap(),
        digest(Family::Sm9, b"abc", false).unwrap(),
    ] {
        let mut ber = normal.clone();
        ber[1] = 128;
        ber[15] = 128;
        ber.extend_from_slice(&[0; 4]);
        assert!(inspect(&ber).is_err());
        assert_eq!(parse_ber(&ber).unwrap(), normal);
        ber.pop();
        assert!(parse_ber(&ber).is_err());
        ber.extend_from_slice(&[0, 0]);
        assert!(parse_ber(&ber).is_err());
    }
    let a = identity::sm2(b"\x30\0", 1).unwrap();
    let key = gmkit::sm2::PrivateKey::generate().unwrap();
    let signed = signed::sign_sm2(&key, b"", &a, b"abc", false, false).unwrap();
    assert!(parse_ber(&signed).is_err());
    assert!(parse_ber(&[0x30, 0x80].repeat(100)).is_err());
    assert!(parse_ber(&[4, 0x80, 0, 0]).is_err());
}
