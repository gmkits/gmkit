//! Real Rust ↔ Java peer test. No private keys or session keys leave their process.
//! Run via tests/java/run.sh. Length-prefixed fields are test-local framing only.
#![cfg(all(feature = "sm2", feature = "sm4"))]

use gmkit::{
    hybrid::{self, Envelope},
    sm2::{self, CipherMode, PrivateKey, PublicKey, SignatureFormat, exchange::Exchange},
    sm3, sm4,
};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const RUST: &[u8] = "发起方-Rust".as_bytes();
const JAVA: &[u8] = "响应方-Java".as_bytes();
const MESSAGE: &[u8] = "GMKit\0跨语言 SM2 + SM4 🧪".as_bytes();
const AAD: &[u8] = &[0, 255, 42];
const SIGNATURES: [SignatureFormat; 2] = [SignatureFormat::Raw, SignatureFormat::Der];
const CIPHERS: [CipherMode; 2] = [CipherMode::C1C3C2, CipherMode::C1C2C3];

fn read(reader: &mut impl Read) -> Result<Vec<u8>> {
    let mut len = [0; 2];
    reader.read_exact(&mut len)?;
    let mut bytes = vec![0; u16::from_be_bytes(len) as usize];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write(writer: &mut impl Write, bytes: &[u8]) -> Result<()> {
    writer.write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
    writer.write_all(bytes)?;
    Ok(())
}

fn send(writer: &mut impl Write, local: &PrivateKey, peer: &PublicKey) -> Result<()> {
    for format in SIGNATURES {
        write(writer, &local.sign(MESSAGE, RUST, format)?)?;
    }
    for mode in CIPHERS {
        let raw = peer.encrypt(MESSAGE, mode)?;
        write(writer, &raw)?;
        write(writer, &sm2::ciphertext_to_der(&raw, mode)?)?;
    }
    let mut ccm = sm4::Options::ccm(&[], AAD);
    ccm.tag_len = Some(8);
    for sealed in [
        hybrid::seal(peer, MESSAGE, &[])?,
        hybrid::seal_with(peer, MESSAGE, ccm)?,
    ] {
        write(writer, &sealed.encrypted_key)?;
        write(writer, &sealed.ciphertext)?;
        write(writer, &sealed.nonce)?;
        write(writer, &sealed.tag)?;
    }
    Ok(())
}

fn receive(mut response: &[u8], local: &PrivateKey, peer: &PublicKey, key: &[u8]) -> Result<()> {
    let prk = sm3::hkdf_extract(key, AAD)?;
    let okm = sm3::hkdf_expand(prk.as_slice(), MESSAGE, 42)?;
    let default_salt = sm3::hkdf(key, &[], &[], 42)?;
    let password_key = sm3::pbkdf2(key, MESSAGE, 1000, 40)?;
    for derived in [key, prk.as_slice(), &okm, &default_salt, &password_key] {
        assert!(sm3::verify_hmac(derived, MESSAGE, &read(&mut response)?)?);
    }
    for format in SIGNATURES {
        let signature = read(&mut response)?;
        assert!(peer.verify(MESSAGE, JAVA, &signature, format)?);
        assert!(!peer.verify(MESSAGE, RUST, &signature, format)?);
    }
    for mode in CIPHERS {
        let raw = read(&mut response)?;
        let der = read(&mut response)?;
        assert!(sm2::ciphertext_from_der(&der, mode)? == raw);
        assert!(local.decrypt(&raw, mode)?.as_slice() == MESSAGE);
        assert!(local.decrypt(&der, mode)?.as_slice() == MESSAGE);
    }
    for (mode, aad, tag_len) in [(sm4::Mode::Gcm, &[][..], 16), (sm4::Mode::Ccm, AAD, 8)] {
        let mut sealed = Envelope {
            mode,
            encrypted_key: read(&mut response)?,
            ciphertext: read(&mut response)?,
            nonce: read(&mut response)?,
            tag: read(&mut response)?,
        };
        assert_eq!(sealed.nonce.len(), 12);
        assert_eq!(sealed.tag.len(), tag_len);
        assert!(hybrid::open(local, &sealed, aad)?.as_slice() == MESSAGE);
        assert!(hybrid::open(local, &sealed, b"wrong").is_err());
        sealed.tag[0] ^= 1;
        assert!(hybrid::open(local, &sealed, aad).is_err());
    }
    assert!(response.is_empty(), "trailing Java data");
    Ok(())
}

#[test]
#[ignore = "requires a compiled Java peer; run tests/java/run.sh"]
fn java_and_rust() -> Result<()> {
    let local = PrivateKey::generate()?;
    let ephemeral = PrivateKey::generate()?;
    let mut java = Command::new("java")
        .arg("-cp")
        .arg(std::env::var_os("GMKIT_PEER_CLASSPATH").ok_or("missing peer classpath")?)
        .arg("SmPeer")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut writer = java.stdin.take().ok_or("missing Java stdin")?;
    let reader = java.stdout.as_mut().ok_or("missing Java stdout")?;
    write(&mut writer, &local.public_key().to_sec1(false))?;
    write(&mut writer, &ephemeral.public_key().to_sec1(false))?;
    let peer = PublicKey::from_sec1(&read(reader)?)?;
    let peer_ephemeral = PublicKey::from_sec1(&read(reader)?)?;
    let exchange = Exchange::with_ephemeral(&local, RUST, &peer, JAVA, 32, ephemeral)?;
    let confirmed = exchange.initiate(&peer_ephemeral, &read(reader)?)?;
    write(&mut writer, &confirmed.s2)?;
    send(&mut writer, &local, &peer)?;
    // Java waits for EOF before returning its authenticated response.
    drop(writer);
    let output = java.wait_with_output()?;
    assert!(
        output.status.success(),
        "Java peer rejected the Rust payload"
    );
    receive(&output.stdout, &local, &peer, confirmed.key.as_bytes())?;
    println!(
        "GMKit Rust/Java peer passed: SM2 signatures, ciphertexts, key confirmation, HKDF-SM3, PBKDF2-SM3, SM4-GCM/CCM envelopes"
    );
    Ok(())
}
