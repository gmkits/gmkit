use gmkit::sm2::{CipherMode, DEFAULT_USER_ID, PrivateKey, PublicKey, SignatureFormat};
use serde_json::Value;

pub fn check_case(case: &Value) {
    let bytes = |name: &str| hex::decode(case[name].as_str().unwrap()).unwrap();
    let sk = PrivateKey::from_bytes(&bytes("privateKeyHex")).unwrap();
    let pk = PublicKey::from_sec1(&bytes("publicKeyHex")).unwrap();
    assert_eq!(sk.public_key(), pk);
    let input = case["input"].as_str().unwrap().as_bytes();
    let expected = &case["expected"];
    match case["op"].as_str().unwrap() {
        "encrypt" => {
            let mode = match case["mode"].as_str().unwrap() {
                "C1C3C2" => CipherMode::C1C3C2,
                "C1C2C3" => CipherMode::C1C2C3,
                other => panic!("unknown SM2 cipher order: {other}"),
            };
            let encrypted = pk.encrypt(input, mode).unwrap();
            let plain = sk.decrypt(&encrypted, mode).unwrap();
            assert_eq!(
                plain.as_slice(),
                expected["plain"].as_str().unwrap().as_bytes()
            );
        }
        "sign" => {
            let format = SignatureFormat::default();
            let signature = sk.sign(input, DEFAULT_USER_ID, format).unwrap();
            let valid = pk
                .verify(input, DEFAULT_USER_ID, &signature, format)
                .unwrap();
            assert_eq!(expected["verify"], valid);
        }
        other => panic!("unexpected SM2 case: {other}"),
    }
}
