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
