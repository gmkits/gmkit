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
        Some("consume-v1") => consume(dir, true),
        Some("kex-initiator") => kex(dir, true),
        Some("kex-responder") => kex(dir, false),
        _ => Err("unknown interop action".into()),
    }
}
