use gmkit::sm4::{Mode, Options, Padding, decrypt, encrypt};
use serde_json::Value;

pub fn check_case(case: &Value) {
    let id = case["id"].as_str().unwrap();
    assert_eq!(case["op"], "encrypt", "{id}");
    let decode = |value: &Value| hex::decode(value.as_str().unwrap()).unwrap();
    let key = decode(&case["keyHex"]);
    let iv = case.get("ivHex").map(decode).unwrap_or_default();
    let aad = case.get("aadHex").map(decode).unwrap_or_default();
    let plaintext = match (case.get("input"), case.get("inputHex")) {
        (Some(text), None) => text.as_str().unwrap().as_bytes().to_vec(),
        (None, Some(raw)) => decode(raw),
        _ => panic!("missing or ambiguous SM4 input for {id}"),
    };
    let options = Options {
        mode: match case["mode"].as_str().unwrap() {
            "ECB" => Mode::Ecb,
            "CBC" => Mode::Cbc,
            "CTR" => Mode::Ctr,
            "CFB" => Mode::Cfb,
            "OFB" => Mode::Ofb,
            "GCM" => Mode::Gcm,
            "CCM" => Mode::Ccm,
            _ => panic!("unknown SM4 mode for {id}"),
        },
        padding: match case["padding"].as_str().unwrap() {
            "PKCS7" => Padding::Pkcs7,
            "NONE" => Padding::None,
            "ZERO" => Padding::Zero,
            _ => panic!("unknown SM4 padding for {id}"),
        },
        iv: &iv,
        aad: &aad,
        tag_len: case
            .get("tagLength")
            .map(|n| n.as_u64().unwrap().try_into().unwrap()),
    };
    let ciphertext = decode(&case["expected"]["cipherHex"]);
    let tag = case["expected"].get("tagHex").map(decode);
    let result = encrypt(&key, &plaintext, options).unwrap();
    assert_eq!(result.ciphertext, ciphertext, "{id}");
    assert_eq!(result.tag, tag, "{id}");
    assert_eq!(
        decrypt(&key, &ciphertext, tag.as_deref(), options).unwrap(),
        plaintext,
        "{id}"
    );
}
