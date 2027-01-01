//! Public API throughput for one thread. No secrets are printed.
//! For cross-revision comparisons set GMKIT_SM9_BENCH_FIXTURES to the same
//! directory created by `cargo run --example interop -- DIR produce`.
//! Ephemeral values for signing, encapsulation and exchange still use the OS RNG.
#![forbid(unsafe_code)]

use gmkit_sm9::{EncMaster, Error, KexSession, Result, SignContext, SignMaster};
use std::hint::black_box;
use std::time::{Duration, Instant};
use std::{env, fs, path::PathBuf};

const ALICE: &[u8] = b"Alice";
const BOB: &[u8] = b"Bob";
const MESSAGE: &[u8] = b"gmkit-sm9";
const KEY_BYTES: usize = 32;
const SAMPLES: usize = 7;
const ITERATIONS: u32 = 20;
const WARMUP: u32 = 4;

fn measure<T>(label: &str, mut operation: impl FnMut() -> Result<T>) -> Result<()> {
    for _ in 0..WARMUP {
        black_box(operation()?);
    }
    let mut times = [Duration::ZERO; SAMPLES];
    for elapsed in &mut times {
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            black_box(operation()?);
        }
        *elapsed = start.elapsed();
    }
    times.sort_unstable();
    let seconds = times[SAMPLES / 2].as_secs_f64() / f64::from(ITERATIONS);
    println!(
        "{label:<24} {:>10.2} us/op  {:>10.2} ops/s",
        seconds * 1e6,
        1.0 / seconds
    );
    Ok(())
}

fn message() -> Result<SignContext> {
    let mut ctx = SignContext::new();
    ctx.update(black_box(MESSAGE))?;
    Ok(ctx)
}

fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let fixtures = env::var_os("GMKIT_SM9_BENCH_FIXTURES").map(PathBuf::from);
    let (sign, enc) = if let Some(dir) = &fixtures {
        let pass = b"test-pass";
        (
            SignMaster::from_pem(&fs::read(dir.join("sign-master.pem"))?, pass)?,
            EncMaster::from_pem(&fs::read(dir.join("enc-master.pem"))?, pass)?,
        )
    } else {
        (SignMaster::generate()?, EncMaster::generate()?)
    };
    let signer = sign.extract(ALICE)?;
    let alice = enc.extract(ALICE)?;
    let bob = enc.extract(BOB)?;
    let (signature, ciphertext) = if let Some(dir) = &fixtures {
        (
            fs::read(dir.join("sig.der"))?,
            fs::read(dir.join("kem.raw"))?,
        )
    } else {
        (
            message()?.sign(&signer)?,
            enc.encapsulate(BOB, KEY_BYTES, false)?.ciphertext,
        )
    };
    if !message()?.verify(&sign, ALICE, &signature)? {
        return Err("invalid benchmark signature".into());
    }
    let secret = bob.decapsulate(BOB, &ciphertext, KEY_BYTES)?;
    if let Some(dir) = &fixtures {
        let expected = zeroize::Zeroizing::new(fs::read(dir.join("kem.key"))?);
        if secret != expected {
            return Err("invalid benchmark KEM fixture".into());
        }
    }
    drop(secret);

    let source = if fixtures.is_some() {
        "interop"
    } else {
        "generated"
    };
    println!(
        "SM9 public API, inputs={source}, warmup={WARMUP}, median of {SAMPLES} x {ITERATIONS} operations"
    );
    measure("extract-sign", || sign.extract(black_box(ALICE)))?;
    measure("extract-enc", || enc.extract(black_box(BOB)))?;
    measure("sign", || message()?.sign(black_box(&signer)))?;
    measure("verify", || {
        if message()?.verify(&sign, ALICE, black_box(&signature))? {
            Ok(())
        } else {
            Err(Error::Authentication)
        }
    })?;
    measure("kem-encapsulate-32B", || {
        enc.encapsulate(black_box(BOB), KEY_BYTES, false)
    })?;
    measure("kem-decapsulate-32B", || {
        bob.decapsulate(BOB, black_box(&ciphertext), KEY_BYTES)
    })?;
    // One operation includes both participants and both confirmation messages.
    measure("kex-both-confirmed-32B", || {
        let mut a = KexSession::new(black_box(&alice), ALICE, BOB, true, KEY_BYTES, true)?;
        let mut b = KexSession::new(black_box(&bob), BOB, ALICE, false, KEY_BYTES, true)?;
        let s1 = b.receive(&a.public()?)?;
        a.receive(&b.public()?)?;
        let s2 = a.confirm(&s1)?;
        b.confirm(&s2)?;
        if a.key()? != b.key()? {
            return Err(Error::Authentication);
        }
        Ok(())
    })?;
    Ok(())
}
