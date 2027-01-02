use gmkit::sm2::{
    PrivateKey,
    exchange::{Exchange, Role},
};
use serde_json::Value;

pub fn check_case(case: &Value) {
    assert_eq!(case["id"], "sm2-key-exchange-fixed");
    assert_eq!(case["op"], "key-exchange");
    let key = |field: &str| {
        let bytes = hex::decode(case[field].as_str().unwrap()).unwrap();
        PrivateKey::from_bytes(&bytes).unwrap()
    };
    let alice_id = case["initiatorId"].as_str().unwrap().as_bytes();
    let bob_id = case["responderId"].as_str().unwrap().as_bytes();
    let length = usize::try_from(case["keyLengthBytes"].as_u64().unwrap()).unwrap();
    let alice = key("initiatorStaticPrivateKeyHex");
    let bob = key("responderStaticPrivateKeyHex");
    let alice_public = alice.public_key();
    let bob_public = bob.public_key();
    let initiator = || {
        Exchange::with_ephemeral(
            &alice,
            alice_id,
            &bob_public,
            bob_id,
            length,
            key("initiatorEphemeralPrivateKeyHex"),
        )
        .unwrap()
    };
    let responder = || {
        Exchange::with_ephemeral(
            &bob,
            bob_id,
            &alice_public,
            alice_id,
            length,
            key("responderEphemeralPrivateKeyHex"),
        )
        .unwrap()
    };

    let a = initiator();
    let b = responder();
    let ra = a.ephemeral_public_key();
    let rb = b.ephemeral_public_key();
    let pending = b.respond(&ra).unwrap();
    let expected = &case["expected"];
    assert_eq!(expected["s1Hex"], hex::encode(pending.s1()));
    let confirmed = a.initiate(&rb, &pending.s1()).unwrap();
    assert_eq!(expected["s2Hex"], hex::encode(confirmed.s2));
    let responder_key = pending.confirm(&confirmed.s2).unwrap();
    let a_unconfirmed = initiator()
        .derive_unconfirmed(Role::Initiator, &rb)
        .unwrap();
    let b_unconfirmed = responder()
        .derive_unconfirmed(Role::Responder, &ra)
        .unwrap();
    for derived in [confirmed.key, responder_key, a_unconfirmed, b_unconfirmed] {
        assert_eq!(expected["sharedKeyHex"], hex::encode(derived.as_bytes()));
    }
}
