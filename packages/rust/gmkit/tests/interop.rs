//! Run exactly the Java/TypeScript Guomi cases in the shared manifest.
//! Full-workspace validation of that manifest's schema remains in Java and TS.
#![cfg(all(feature = "sm2", feature = "sm4", feature = "zuc"))]

use gmkit::{sm3, zuc};
use serde_json::Value;
use std::collections::BTreeSet;

#[path = "support/exchange.rs"]
mod exchange;
#[path = "support/sm2.rs"]
mod sm2;
#[path = "support/sm4.rs"]
mod sm4;

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn check_zuc(c: &Value, defaults: &Value) {
    let key = unhex(c.get("keyHex").unwrap_or(&defaults["zucKeyHex"]));
    let iv = unhex(c.get("ivHex").unwrap_or(&defaults["zucIvHex"]));
    let data = match (c.get("input"), c.get("inputHex")) {
        (Some(s), None) => s.as_str().unwrap().as_bytes().to_vec(),
        (None, Some(h)) => unhex(h),
        (None, None) => Vec::new(),
        _ => panic!("ambiguous input"),
    };
    let expected = &c["expected"];
    let radio = || {
        zuc::Radio::new(
            c["count"].as_u64().unwrap().try_into().unwrap(),
            c["bearer"].as_u64().unwrap().try_into().unwrap(),
            c["direction"].as_u64().unwrap().try_into().unwrap(),
        )
        .unwrap()
    };
    let bits = c
        .get("bitLength")
        .map(|n| usize::try_from(n.as_u64().unwrap()).unwrap())
        .unwrap_or(data.len() * 8);
    match c["op"].as_str().unwrap() {
        "keystream" => assert_eq!(
            zuc::keystream(
                &key,
                &iv,
                c["lengthBytes"].as_u64().unwrap().try_into().unwrap()
            )
            .unwrap(),
            unhex(&expected["hex"])
        ),
        "encrypt" => {
            let ct = zuc::encrypt(&key, &iv, &data).unwrap();
            assert_eq!(ct, unhex(&expected["cipherHex"]));
            assert_eq!(zuc::decrypt(&key, &iv, &ct).unwrap(), data);
        }
        "eea3" => assert_eq!(radio().eea3(&key, bits).unwrap(), unhex(&expected["hex"])),
        "eea3-encrypt" => assert_eq!(
            radio().eea3_encrypt(&key, &data, bits).unwrap(),
            unhex(&expected["cipherHex"])
        ),
        "eia3" => assert_eq!(
            radio().eia3(&key, &data, bits).unwrap().as_slice(),
            unhex(&expected["macHex"])
        ),
        other => panic!("unrecognized ZUC operation: {other}"),
    }
}

#[test]
fn shared_java_typescript_vectors() {
    let manifest: Value =
        serde_json::from_str(include_str!("../../../../vectors/interop.json")).unwrap();
    assert_eq!(manifest["schemaVersion"], 2);
    let mut exercised = BTreeSet::new();
    for c in manifest["cases"].as_array().unwrap() {
        match (c["algo"].as_str().unwrap(), c["op"].as_str().unwrap()) {
            ("SM3", "digest") => assert_eq!(
                sm3::digest(c["input"].as_str().unwrap().as_bytes()).as_slice(),
                unhex(&c["expected"]["hex"])
            ),
            ("KDF", "derive") if c["hash"] == "SM3" && c["kdf"] == "HKDF" => {
                let key = sm3::hkdf(
                    &unhex(&c["ikmHex"]),
                    &unhex(&c["saltHex"]),
                    &unhex(&c["infoHex"]),
                    c["length"].as_u64().unwrap().try_into().unwrap(),
                )
                .unwrap();
                assert_eq!(*key, unhex(&c["expected"]["hex"]));
            }
            ("ZUC", _) => check_zuc(c, &manifest["defaults"]),
            ("SM4", _) => sm4::check_case(c),
            ("SM2", "key-exchange") => exchange::check_case(c),
            ("SM2", _) => sm2::check_case(c),
            (algo, op) if algo.starts_with("SM") || c["hash"] == "SM3" => {
                panic!("unrecognized operation {algo}/{op}")
            }
            _ => continue,
        }
        assert!(
            exercised.insert(c["id"].as_str().unwrap()),
            "duplicate case: {}",
            c["id"]
        );
    }
    let expected = include_str!("interop.ids").lines().collect::<Vec<_>>();
    assert!(!expected.is_empty());
    assert_eq!(exercised.into_iter().collect::<Vec<_>>(), expected);
}
