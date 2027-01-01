//! Single-threaded public SM4 AEAD API. Compare the same binary target with
//! `--no-default-features --features sm4` and `--no-default-features --features sm4-simd`.
#![forbid(unsafe_code)]

use gmkit::Result;
use gmkit::sm4::{self, Mode, Options};
use std::hint::black_box;
use std::time::{Duration, Instant};

const SAMPLES: usize = 7;

fn measure<T>(
    label: &str,
    size: usize,
    iterations: u32,
    mut operation: impl FnMut() -> Result<T>,
) -> Result<()> {
    for _ in 0..iterations.min(16) {
        black_box(operation()?);
    }
    let mut samples = [Duration::ZERO; SAMPLES];
    for elapsed in &mut samples {
        let timer = Instant::now();
        for _ in 0..iterations {
            black_box(operation()?);
        }
        *elapsed = timer.elapsed();
    }
    samples.sort_unstable();
    let seconds = samples[SAMPLES / 2].as_secs_f64() / f64::from(iterations);
    println!(
        "{label:<12} {size:>4} B  {iterations:>3} ops/sample  {:>10.2} us/op  {:>8.2} MiB/s",
        seconds * 1e6,
        size as f64 / (1024.0 * 1024.0 * seconds)
    );
    Ok(())
}

fn run(mode: Mode, size: usize, benchmark: bool) -> Result<()> {
    let key = sm4::generate_key()?;
    let message = vec![0x42; size];
    let options = Options {
        mode,
        iv: &[0; 12],
        ..Options::default()
    };
    let sealed = sm4::encrypt(&*key, &message, options)?;
    let open = || {
        sm4::decrypt(
            black_box(&*key),
            black_box(&sealed.ciphertext),
            sealed.tag.as_deref(),
            options,
        )
    };
    assert_eq!(open()?, message);
    if !benchmark {
        return Ok(());
    }

    // Reserve nonce zero for the decryption fixture and keep counting across
    // warmup and measurement. Key generation stays outside the timed region.
    let iterations = if size == 32 { 128 } else { 4 };
    let mut counter = 0u64;
    measure(&format!("{mode:?} encrypt"), size, iterations, || {
        counter += 1;
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        sm4::encrypt(
            black_box(&*key),
            black_box(&message),
            Options {
                iv: &nonce,
                ..options
            },
        )
    })?;
    measure(&format!("{mode:?} decrypt"), size, iterations, open)
}

fn main() -> Result<()> {
    // Cargo test --all-targets executes harness=false binaries without --bench.
    // Keep its correctness check short, even on the scalar fallback.
    let benchmark = std::env::args_os().any(|arg| arg == "--bench");
    if benchmark {
        println!(
            "SM4 AEAD, arch={}, sm4-simd={}, nonce=12 B, tag=16 B, empty AAD, median of {SAMPLES} samples",
            std::env::consts::ARCH,
            cfg!(feature = "sm4-simd")
        );
    }
    for mode in [Mode::Gcm, Mode::Ccm] {
        for size in [32, 8192] {
            run(mode, size, benchmark)?;
        }
    }
    Ok(())
}
