//! Test-only interop driver. The password and on-disk KEM secret are public fixtures.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
use gmkit_sm9::{
    DecryptOptions, EncMaster, EncUser, EncryptOptions, KexSession, Scheme, SignContext,
    SignMaster, SignUser,
};
use std::io::{self, Write};
use std::{env, fs, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PASS: &[u8] = b"test-pass";
const ALICE: &[u8] = b"Alice";
const BOB: &[u8] = b"Bob";
const MSG: &[u8] = b"gmkit-sm9";
const MODES: [(&str, Scheme); 4] = [
    ("xor", Scheme::Xor),
    ("ecb", Scheme::Ecb),
    ("cbc-zero", Scheme::CbcZeroIv),
    ("cbc-prefix", Scheme::CbcPrefixedIv),
];

fn message() -> Result<SignContext> {
    let mut ctx = SignContext::new();
    ctx.update(MSG)?;
    Ok(ctx)
}
fn check(ok: bool) -> Result<()> {
    if !ok {
        return Err("SM9 fixture mismatch".into());
    }
    Ok(())
}
fn produce(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let sign = SignMaster::generate()?;
    let alice = sign.extract(ALICE)?;
    let enc = EncMaster::generate()?;
    let bob = enc.extract(BOB)?;
    fs::write(dir.join("sign-master.pem"), sign.to_pem(PASS)?)?;
    fs::write(dir.join("sign-public.pem"), sign.to_public_pem()?)?;
    fs::write(dir.join("sign-user.pem"), alice.to_pem(PASS)?)?;
    fs::write(dir.join("enc-master.pem"), enc.to_pem(PASS)?)?;
    fs::write(dir.join("enc-public.pem"), enc.to_public_pem()?)?;
    fs::write(dir.join("enc-user.pem"), bob.to_pem(PASS)?)?;
    fs::write(dir.join("sig.der"), message()?.sign(&alice)?)?;
    fs::write(dir.join("legacy.der"), enc.encrypt_legacy(BOB, MSG)?)?;
    for (name, scheme) in MODES {
        let ct = enc.encrypt(
            BOB,
            MSG,
            EncryptOptions {
                scheme,
                ..Default::default()
            },
        )?;
        fs::write(dir.join(format!("{name}.der")), ct)?;
    }
    let kem = enc.encapsulate(BOB, 32, false)?;
    fs::write(dir.join("kem.raw"), kem.ciphertext)?;
    fs::write(dir.join("kem.key"), kem.secret.as_slice())?;
    Ok(())
}
fn master(dir: &Path) -> Result<EncMaster> {
    Ok(EncMaster::from_pem(
        &fs::read(dir.join("enc-master.pem"))?,
        PASS,
    )?)
}
fn consume(dir: &Path, v1: bool) -> Result<()> {
    let read = |name: &str| fs::read(dir.join(name));
    let sign = SignMaster::from_pem(&read("sign-master.pem")?, PASS)?;
    let verify = SignMaster::from_public_pem(&read("sign-public.pem")?)?;
    let alice = SignUser::from_pem(&read("sign-user.pem")?, PASS)?;
    let enc = master(dir)?;
    let public = EncMaster::from_public_pem(&read("enc-public.pem")?)?;
    let bob = EncUser::from_pem(&read("enc-user.pem")?, PASS)?;
    check(sign.to_public_pem()? == verify.to_public_pem()?)?;
    check(enc.to_public_pem()? == public.to_public_pem()?)?;
    check(message()?.verify(&verify, ALICE, &read("sig.der")?)?)?;
    check(message()?.verify(&verify, ALICE, &message()?.sign(&alice)?)?)?;
    check(bob.decrypt_legacy(BOB, &read("legacy.der")?)? == MSG)?;
    check(bob.decrypt_legacy(BOB, &public.encrypt_legacy(BOB, MSG)?)? == MSG)?;
    if v1 {
        return Ok(());
    }
    for (name, scheme) in MODES {
        let ct = read(&format!("{name}.der"))?;
        check(
            bob.decrypt(
                BOB,
                &ct,
                DecryptOptions {
                    scheme,
                    ..Default::default()
                },
            )? == MSG,
        )?;
    }
    let k = bob.decapsulate(BOB, &read("kem.raw")?, 32)?;
    check(k.as_slice() == read("kem.key")?)
}

// BC 1.87 separates KEM and IBE key usage. Use a fresh master and a multi-block
// message for the independent IBE peer, leaving the original parity fixtures alone.
const LONG_MSG: &[u8; 39] = b"GMKit SM9 multi-block interop test data";
const BC_IBE: [(&str, Scheme, &[u8]); 3] = [
    ("xor.der", Scheme::Xor, MSG),
    ("xor-long.der", Scheme::Xor, LONG_MSG),
    ("ecb-long.der", Scheme::Ecb, LONG_MSG),
];

fn produce_bc(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let enc = EncMaster::generate()?;
    let bob = enc.extract(BOB)?;
    fs::write(dir.join("enc-public.pem"), enc.to_public_pem()?)?;
    fs::write(dir.join("enc-user.pem"), bob.to_pem(PASS)?)?;
    for (name, scheme, message) in BC_IBE {
        let options = EncryptOptions {
            scheme,
            ..Default::default()
        };
        fs::write(dir.join(name), enc.encrypt(BOB, message, options)?)?;
    }
    let options = EncryptOptions {
        compressed: true,
        ..Default::default()
    };
    let compressed = enc.encrypt(BOB, MSG, options)?;
    check(bob.decrypt(BOB, &compressed, DecryptOptions::default())? == MSG)?;
    fs::write(dir.join("compressed.der"), compressed)?;
    fs::write(dir.join("legacy.der"), enc.encrypt_legacy(BOB, MSG)?)?;
    Ok(())
}

fn consume_bc(dir: &Path) -> Result<()> {
    let bob = EncUser::from_pem(&fs::read(dir.join("enc-user.pem"))?, PASS)?;
    for (name, scheme, message) in BC_IBE {
        let options = DecryptOptions {
            scheme,
            ..Default::default()
        };
        let response = fs::read(dir.join(format!("bc-{name}")))?;
        check(response != fs::read(dir.join(name))?)?;
        check(bob.decrypt(BOB, &response, options)? == message)?;
    }
    Ok(())
}

fn from_hex(s: &str) -> Result<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err("bad hex".into());
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|part| Ok(u8::from_str_radix(std::str::from_utf8(part)?, 16)?))
        .collect()
}
fn receive() -> Result<Vec<u8>> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    from_hex(line.trim())
}
fn send(value: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    for b in value {
        write!(&mut out, "{b:02x}")?;
    }
    writeln!(&mut out)?;
    out.flush()?;
    Ok(())
}
fn kex(dir: &Path, initiator: bool) -> Result<()> {
    let (own, peer) = if initiator {
        (ALICE, BOB)
    } else {
        (BOB, ALICE)
    };
    let user = master(dir)?.extract(own)?;
    let mut session = KexSession::new(&user, own, peer, initiator, 32, true)?;
    send(&session.public()?)?;
    let s1 = session.receive(&receive()?)?;
    if !initiator {
        send(&s1)?;
    }
    let s2 = session.confirm(&receive()?)?;
    if initiator {
        send(&s2)?;
    }
    send(&session.key()?)
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let directory = args.next().ok_or("missing test directory")?;
    let dir = Path::new(&directory);
    match args.next().as_deref() {
        Some("produce") => produce(dir),
        Some("consume") => consume(dir, false),
        Some("produce-bc") => produce_bc(dir),
        Some("consume-bc") => consume_bc(dir),
        Some("consume-v1") => consume(dir, true),
        Some("cases") => cases(dir),
        Some("kex-initiator") => kex(dir, true),
        Some("kex-responder") => kex(dir, false),
        _ => Err("unknown interop action".into()),
    }
}

fn cases(dir: &Path) -> Result<()> {
    let enc = master(dir)?;
    let alice = enc.extract(ALICE)?;
    let bob = EncUser::from_pem(&fs::read(dir.join("enc-user.pem"))?, PASS)?;
    for line in fs::read_to_string(dir.join("cases.txt"))?.lines() {
        let (id, value) = line.split_once(' ').ok_or("expected case ID and input")?;
        let accepted = run_case(id, value, &enc, &alice, &bob)?;
        println!("{id} {} {value}", if accepted { "pass" } else { "reject" });
    }
    Ok(())
}

fn blob(raw: Vec<u8>) -> Result<bool> {
    use gmkit_sm9::{KemEncapsulation, kem_from_der, kem_to_der};
    // GB/T 41389-2022 A.6. Compare both wire and archive bytes, then decode.
    let key = hex_literal::hex!("4ff5cf86d2ad40c8f4bac98d76abdbde0c0e2f0a829d3f911ef5b2bce0695480");
    let der = kem_to_der(&raw)?;
    check(der == [&[3, 0x42, 0][..], &raw].concat())?;
    check(kem_from_der(&der)? == raw)?;
    let pair = KemEncapsulation {
        ciphertext: raw,
        secret: zeroize::Zeroizing::new(key.to_vec()),
    };
    let archive = pair.to_package_der()?;
    check(archive.as_slice() == [&[0x30, 0x66, 4, 32][..], &key, &der].concat())?;
    let decoded = KemEncapsulation::from_package_der(&archive)?;
    Ok(decoded.ciphertext == pair.ciphertext && decoded.secret.as_slice() == key)
}

fn run_case(
    id: &str,
    value: &str,
    enc: &EncMaster,
    alice: &EncUser,
    bob: &EncUser,
) -> Result<bool> {
    use gmkit_sm9::{Error, MAX_SINGLE_IBE_CIPHERTEXT_BYTES};
    if id == "kem-blob" {
        return blob(from_hex(value)?);
    }
    if id.starts_with("kem-reject-") {
        return Ok(bob.decapsulate(BOB, &from_hex(value)?, 32).is_ok());
    }
    if id == "der-too-large" {
        let len = value.parse::<usize>()?;
        check(len <= MAX_SINGLE_IBE_CIPHERTEXT_BYTES + 1)?;
        return Ok(bob
            .decrypt(BOB, &vec![0; len], DecryptOptions::default())
            .is_ok());
    }
    let (operation, parameter) = id.split_once('-').ok_or("unknown case")?;
    match operation {
        "kem" => {
            let len = value.parse()?;
            let pair = match enc.encapsulate(BOB, len, false) {
                Err(Error::InvalidInput) => return Ok(false),
                result => result?,
            };
            Ok(pair.secret.len() == len
                && bob.decapsulate(BOB, &pair.ciphertext, len)? == pair.secret)
        }
        "kex" => {
            let len = value.parse()?;
            let mut a = match KexSession::new(alice, ALICE, BOB, true, len, true) {
                Err(Error::InvalidInput) => return Ok(false),
                result => result?,
            };
            let mut b = KexSession::new(bob, BOB, ALICE, false, len, true)?;
            let s1 = b.receive(&a.public()?)?;
            a.receive(&b.public()?)?;
            let s2 = a.confirm(&s1)?;
            b.confirm(&s2)?;
            Ok(a.key()?.len() == len && a.key()? == b.key()?)
        }
        "ibe" | "tamper" => {
            let (_, scheme) = MODES
                .into_iter()
                .find(|(name, _)| *name == parameter)
                .ok_or("unknown scheme")?;
            let data = from_hex(value)?;
            let mut ct = enc.encrypt(
                BOB,
                &data,
                EncryptOptions {
                    scheme,
                    ..Default::default()
                },
            )?;
            let opts = DecryptOptions {
                scheme,
                ..Default::default()
            };
            if operation == "tamper" {
                *ct.last_mut().ok_or("empty ciphertext")? ^= 1;
                return Ok(bob.decrypt(BOB, &ct, opts).is_ok());
            }
            Ok(bob.decrypt(BOB, &ct, opts)? == data)
        }
        _ => Err("unknown case".into()),
    }
}
