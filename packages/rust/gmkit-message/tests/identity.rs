use gmkit::sm9::{EncMaster, KexSession};
use gmkit_message::{Family, agreement::AgreementInfo, der, identity};
#[test]
fn issuer_and_serial() {
    let cert = include_bytes!("../../../../vectors/messages/sm2-cert.der");
    let id = identity::issuer_and_serial(cert).unwrap();
    assert!(id.ends_with(&[2, 1, 2]));
    let empty = b"\x30\0";
    assert!(identity::sm2(empty, 0).is_err());
    assert!(identity::sm2_bytes(empty, &[0, 1]).is_err());
    assert!(identity::sm2_bytes(empty, &[255; 20]).is_err());
    assert_eq!(
        identity::sm2(empty, 128).unwrap(),
        b"\x30\x06\x30\x00\x02\x02\x00\x80"
    );
    let point = gmkit::sm2::PrivateKey::generate()
        .unwrap()
        .public_key()
        .to_sec1(false);
    let msg = AgreementInfo::Sm2 {
        point: &point,
        certificate: cert,
        user_id: b"alice",
    };
    let encoded = msg.encode().unwrap();
    assert_eq!(AgreementInfo::parse(&encoded).unwrap(), msg);

    for wire_len in [0usize, 8191, 8192] {
        let uid = vec![0x42; wire_len];
        let boundary_msg = AgreementInfo::Sm2 {
            point: &point,
            certificate: cert,
            user_id: &uid,
        };
        let der = boundary_msg.encode().unwrap();
        assert_eq!(AgreementInfo::parse(&der).unwrap(), boundary_msg);
        let pub_key = gmkit::sm2::PublicKey::from_sec1(&point).unwrap();
        if wire_len < 8192 {
            assert!(pub_key.compute_z_exact(&uid).is_ok());
        } else {
            assert!(pub_key.compute_z_exact(&uid).is_err());
        }
    }

    let alice_static = gmkit::sm2::PrivateKey::generate().unwrap();
    let bob_static = gmkit::sm2::PrivateKey::generate().unwrap();
    for id_case in [Vec::new(), b"A\x00\xff".to_vec(), vec![0x42; 8191]] {
        let alice_ex = gmkit::sm2::exchange::Exchange::new_exact(
            &alice_static,
            &id_case,
            &bob_static.public_key(),
            b"Bob",
            16,
        )
        .unwrap();
        let bob_ex = gmkit::sm2::exchange::Exchange::new_exact(
            &bob_static,
            b"Bob",
            &alice_static.public_key(),
            &id_case,
            16,
        )
        .unwrap();
        let rb = bob_ex.ephemeral_public_key();
        let pending = bob_ex.respond(&alice_ex.ephemeral_public_key()).unwrap();
        let confirmed = alice_ex.initiate(&rb, &pending.s1()).unwrap();
        let bob_key = pending.confirm(&confirmed.s2).unwrap();
        assert_eq!(bob_key.as_bytes(), confirmed.key.as_bytes());
    }

    // Empty wire ID (ENTL = 0) with with_ephemeral_exact must differ from DEFAULT_USER_ID substitution
    let eph_a_bytes = gmkit::sm2::PrivateKey::generate().unwrap().to_bytes();
    let eph_b_bytes = gmkit::sm2::PrivateKey::generate().unwrap().to_bytes();
    let eph_a1 = gmkit::sm2::PrivateKey::from_bytes(&eph_a_bytes[..]).unwrap();
    let eph_b1 = gmkit::sm2::PrivateKey::from_bytes(&eph_b_bytes[..]).unwrap();
    let exact_a = gmkit::sm2::exchange::Exchange::with_ephemeral_exact(
        &alice_static,
        b"",
        &bob_static.public_key(),
        b"Bob",
        16,
        eph_a1,
    )
    .unwrap();
    let exact_b = gmkit::sm2::exchange::Exchange::with_ephemeral_exact(
        &bob_static,
        b"Bob",
        &alice_static.public_key(),
        b"",
        16,
        eph_b1,
    )
    .unwrap();
    let rb_exact = exact_b.ephemeral_public_key();
    let pending_exact = exact_b.respond(&exact_a.ephemeral_public_key()).unwrap();
    let confirmed_exact = exact_a.initiate(&rb_exact, &pending_exact.s1()).unwrap();
    let key_exact = pending_exact.confirm(&confirmed_exact.s2).unwrap();

    let eph_a2 = gmkit::sm2::PrivateKey::from_bytes(&eph_a_bytes[..]).unwrap();
    let eph_b2 = gmkit::sm2::PrivateKey::from_bytes(&eph_b_bytes[..]).unwrap();
    let def_a = gmkit::sm2::exchange::Exchange::with_ephemeral(
        &alice_static,
        b"",
        &bob_static.public_key(),
        b"Bob",
        16,
        eph_a2,
    )
    .unwrap();
    let def_b = gmkit::sm2::exchange::Exchange::with_ephemeral(
        &bob_static,
        b"Bob",
        &alice_static.public_key(),
        b"",
        16,
        eph_b2,
    )
    .unwrap();
    let rb_def = def_b.ephemeral_public_key();
    let pending_def = def_b.respond(&def_a.ephemeral_public_key()).unwrap();
    let confirmed_def = def_a.initiate(&rb_def, &pending_def.s1()).unwrap();
    assert_ne!(key_exact.as_bytes(), confirmed_def.key.as_bytes());

    let too_long = vec![0x42; 8192];
    assert!(
        gmkit::sm2::exchange::Exchange::new_exact(
            &alice_static,
            &too_long,
            &bob_static.public_key(),
            b"Bob",
            16,
        )
        .is_err()
    );
}
#[test]
fn binary_id_and_times() {
    let id = identity::sm9(&[255, 0], "20240229000000Z").unwrap();
    assert_eq!(identity::sm9_id(&id).unwrap(), [255, 0]);
    assert!(identity::validate(Family::Sm2, &id).is_err());
    assert!(identity::sm9(b"id", "20230229000000Z").is_err());
    assert!(identity::sm9(b"", "20260228000000Z").is_err());
    let body = der::Reader::new(&id).take(0x30).unwrap();
    let before = der::tlv(0xa1, &[b"\x18\x0f20230101000000Z"]).unwrap();
    assert!(identity::sm9_id(&der::seq(&[body, &before]).unwrap()).is_err());
}
#[test]
fn sm9_agreement_preserves_original_identity_octets() {
    let master = EncMaster::generate().unwrap();
    let a = identity::sm9(b"A", "20260101000000Z").unwrap();
    let b = identity::sm9(b"B", "20260101000000Z").unwrap();
    let mut alice =
        KexSession::new(&master.extract(b"A").unwrap(), b"A", b"B", true, 16, true).unwrap();
    let mut bob =
        KexSession::new(&master.extract(b"B").unwrap(), b"B", b"A", false, 16, true).unwrap();
    let send = |point: &[u8]| {
        let msg = AgreementInfo::Sm9 {
            point,
            initiator: &a,
            responder: &b,
            hid: 3,
        };
        let der = msg.encode().unwrap();
        assert_eq!(AgreementInfo::parse(&der).unwrap(), msg);
        assert!(der.ends_with(&b));
        der
    };
    let ad = send(&alice.public().unwrap());
    let bd = send(&bob.public_compressed().unwrap());
    let AgreementInfo::Sm9 { point: pa, .. } = AgreementInfo::parse(&ad).unwrap() else {
        unreachable!()
    };
    let AgreementInfo::Sm9 { point: pb, .. } = AgreementInfo::parse(&bd).unwrap() else {
        unreachable!()
    };
    let s1 = bob.receive(pa).unwrap();
    alice.receive(pb).unwrap();
    let s2 = alice.confirm(&s1).unwrap();
    bob.confirm(&s2).unwrap();
    assert_eq!(alice.key().unwrap(), bob.key().unwrap());
}
