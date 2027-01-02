use super::*;
use hex_literal::hex;

// Generated with GMKit Java 0.11.0 and BC 1.87 using the public project
// fixture key in vectors/interop.json. These are interoperability fixtures.
const SECRET: [u8; 32] = hex!("228049e009de869baf9aba74f8f8c52e09cde1b52cafb0df7ab154ba4593743e");
const ID: &[u8] = "用户-🧸".as_bytes();
const MSG: &[u8] = b"Hello GMKit";
const SIGNATURE: [u8; 71] = hex!(
    "3045022100912cbd4a574e3faa0d29faac39c8f1e10d7695376732a2e20303e78ca68fa69c"
    "02203a19d8474659662494e9cf660c5ca48d65d286fe4c44912cee1f1104219d832b"
);
const CIPHERTEXT: [u8; 117] = hex!(
    "30730220636bcf2a4652cba00ddb522588d3720858746dc55a76bbc2baabdcdccba9d5cc"
    "02200ffbb2ef7fdb2c675f2f120ab225aae9111787d992a1033d77b52ed208256396"
    "0420cea71fc8ada51dbff107769e0ed77f68c7a8c8e3283eae34d86fd2e270e8150e"
    "040bcf7d733ba41dc40e0cb6e2"
);

#[test]
fn java_za_e_and_signature() -> Result<()> {
    let pk = PrivateKey::from_bytes(&SECRET)?.public_key();
    assert_eq!(
        pk.compute_z(ID)?,
        hex!("c420890b28c7fde5d551ab6640cc84298d568a48d854b493ae6bbf13be0716b8")
    );
    assert_eq!(
        pk.compute_e(MSG, ID)?,
        hex!("30de554e212e23272fbb0df96332a9aa09772bc7bb7e759131baf7b991e98dd3")
    );
    assert_eq!(
        pk.compute_z(b"")?,
        hex!("3af4fc60c5880cd231f2b87c01b1a694480f22a90764a1b14341b24f9ce94d45")
    );
    assert!(pk.verify(MSG, ID, &SIGNATURE, SignatureFormat::Der)?);
    let raw = signature_from_der(&SIGNATURE)?;
    assert_eq!(signature_to_der(&raw)?, SIGNATURE);
    assert!(pk.verify(MSG, ID, &raw, SignatureFormat::Raw)?);
    assert!(!pk.verify(MSG, b"", &raw, SignatureFormat::Raw)?);
    assert!(!pk.verify(MSG, ID, &SIGNATURE, SignatureFormat::Raw)?);
    Ok(())
}

#[test]
fn java_sm2cipher_transcodes_both_layouts() -> Result<()> {
    let sk = PrivateKey::from_bytes(&SECRET)?;
    let old = ciphertext_from_der(&CIPHERTEXT, CipherMode::C1C2C3)?;
    assert_eq!(
        old,
        hex!(
            "04636bcf2a4652cba00ddb522588d3720858746dc55a76bbc2baabdcdccba9d5cc"
            "0ffbb2ef7fdb2c675f2f120ab225aae9111787d992a1033d77b52ed208256396"
            "cf7d733ba41dc40e0cb6e2"
            "cea71fc8ada51dbff107769e0ed77f68c7a8c8e3283eae34d86fd2e270e8150e"
        )
    );
    for mode in [CipherMode::C1C2C3, CipherMode::C1C3C2] {
        let raw = ciphertext_from_der(&CIPHERTEXT, mode)?;
        assert_eq!(ciphertext_to_der(&raw, mode)?, CIPHERTEXT);
        assert_eq!(ciphertext_to_der(&raw[1..], mode)?, CIPHERTEXT);
        for encoded in [&raw[..], &raw[1..], &CIPHERTEXT[..]] {
            assert_eq!(sk.decrypt(encoded, mode)?.as_slice(), MSG);
        }
    }
    assert_eq!(
        sk.decrypt(&old, CipherMode::C1C3C2),
        Err(Error::AuthenticationFailed)
    );
    Ok(())
}

#[test]
fn private_and_public_key_encodings() -> Result<()> {
    let sk = PrivateKey::generate()?;
    let pk = sk.public_key();
    for compressed in [true, false] {
        let point = pk.to_sec1(compressed);
        assert_eq!(point.len(), if compressed { 33 } else { 65 });
        assert_eq!(PublicKey::from_sec1(&point)?, pk);
    }
    assert_eq!(PublicKey::from_spki_der(&pk.to_spki_der()?)?, pk);
    assert_eq!(PublicKey::from_spki_pem(&pk.to_spki_pem()?)?, pk);
    assert_eq!(
        PrivateKey::from_pkcs8_der(&sk.to_pkcs8_der()?)?.public_key(),
        pk
    );
    assert_eq!(
        PrivateKey::from_pkcs8_pem(&sk.to_pkcs8_pem()?)?.public_key(),
        pk
    );
    assert!(PrivateKey::from_pkcs8_der(&pk.to_spki_der()?).is_err());
    assert!(PublicKey::from_spki_pem(&sk.to_pkcs8_pem()?).is_err());
    Ok(())
}

#[test]
fn scalar_and_point_boundaries() -> Result<()> {
    let n = hex!("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123");
    let n_minus_one = hex!("fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122");
    for bad in [&[0; 32][..], &n, &SECRET[..31], &[1; 33]] {
        assert!(PrivateKey::from_bytes(bad).is_err());
    }
    let sk = PrivateKey::from_bytes(&n_minus_one)?;
    assert_eq!(
        sk.sign(MSG, ID, SignatureFormat::Raw),
        Err(Error::InvalidKey)
    );
    for bad in [&[0][..], &[0; 65], &[4; 65], &[2; 32], &[2; 65], &[4; 33]] {
        assert_eq!(PublicKey::from_sec1(bad), Err(Error::InvalidPoint));
    }
    Ok(())
}

#[test]
fn signatures_bind_binary_ids_and_distinguish_prehashed_data() -> Result<()> {
    let sk = PrivateKey::generate()?;
    let pk = sk.public_key();
    assert_eq!(pk.compute_z(DEFAULT_USER_ID)?, pk.compute_z(b"")?);
    assert_eq!(pk.compute_z(&[0; 8192]), Err(Error::InvalidIdentity));
    assert!(pk.compute_z(&[0; 8191]).is_ok());
    assert_eq!(
        sk.sign_digest(&[0; 31], SignatureFormat::Der),
        Err(Error::InvalidLength)
    );
    for format in [SignatureFormat::Der, SignatureFormat::Raw] {
        let binary_id = b"\xff\0binary";
        let sig = sk.sign(b"", binary_id, format)?;
        assert!(pk.verify(b"", binary_id, &sig, format)?);
        assert!(pk.verify_digest(&pk.compute_e(b"", binary_id)?, &sig, format)?);
        assert!(!pk.verify(b"", b"binary", &sig, format)?);
        let legacy = sk.sign_without_z(MSG, format)?;
        assert!(pk.verify_without_z(MSG, &legacy, format)?);
        assert!(!pk.verify(MSG, ID, &legacy, format)?);
    }
    Ok(())
}

#[test]
fn invalid_encodings_and_tampering_are_rejected() -> Result<()> {
    let sk = PrivateKey::from_bytes(&SECRET)?;
    let pk = sk.public_key();
    let mode = CipherMode::default();
    assert_eq!(pk.encrypt(&[], mode), Err(Error::InvalidLength));
    for bytes in [&[0; 64][..], &[0xff; 64], &[1; 63]] {
        assert!(signature_to_der(bytes).is_err());
    }
    for len in 0..SIGNATURE.len() {
        assert!(!pk.verify(MSG, ID, &SIGNATURE[..len], SignatureFormat::Der)?);
    }
    let mut sig = SIGNATURE.to_vec();
    sig.push(0);
    assert!(signature_from_der(&sig).is_err());
    let mut der = CIPHERTEXT.to_vec();
    der.push(0);
    assert!(ciphertext_from_der(&der, mode).is_err());
    let msg = [0x55; 128];
    let mut ct = pk.encrypt(&msg, mode)?;
    assert_eq!(
        sk.decrypt(&ciphertext_to_der(&ct, mode)?, mode)?.as_slice(),
        msg
    );
    assert_eq!(ct[0], 4);
    for index in [65, 97] {
        ct[index] ^= 1;
        assert_eq!(sk.decrypt(&ct, mode), Err(Error::AuthenticationFailed));
        ct[index] ^= 1;
    }
    ct[1..65].fill(0);
    assert!(sk.decrypt(&ct, mode).is_err());
    Ok(())
}
