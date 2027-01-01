//! Exercise encrypted user PEMs across the byte ABI, including failure cleanup.
use gmkit::sm9::{EncMaster, SignMaster};
use gmkit_ffi::*;

macro_rules! call {
    ($function:ident, $out:ident, $($input:ident),+) => {{
        // SAFETY: the inputs and writable array are distinct, live allocations.
        unsafe {
            $function($($input.as_ptr(), $input.len() as u32,)+ $out.as_mut_ptr(), $out.len() as u32)
        }
    }};
}

#[test]
fn pem_signatures_encryption_and_point_encoding() -> gmkit::sm9::Result<()> {
    let id = b"Alice";
    let other = b"Bob";
    let data = b"gmkit ABI v1";
    let password = b"only for this test";
    let wrong = b"not the password";
    let signing = SignMaster::generate()?;
    let public = signing.to_public_pem()?;
    let pem = signing.extract(id)?.to_pem(password)?;
    let mut sig = [0xa5; 128];
    assert_eq!(call!(gmkit_v1_sm9_sign, sig, pem, wrong, data), -2);
    assert_eq!(sig, [0; 128]);
    let size = call!(gmkit_v1_sm9_sign, sig, pem, password, data);
    assert!(size > 0);
    let sig = &sig[..size as usize];
    let mut ok = [0xa5; 4];
    assert_eq!(call!(gmkit_v1_sm9_verify, ok, public, id, data, sig), 1);
    assert_eq!(ok, [1, 0, 0, 0]);
    assert_eq!(call!(gmkit_v1_sm9_verify, ok, public, other, data, sig), -2);
    assert_eq!(ok, [0; 4]);

    let encryption = EncMaster::generate()?;
    let public = encryption.to_public_pem()?;
    let pem = encryption.extract(id)?.to_pem(password)?;
    let mut ct = [0; 256];
    let size = call!(gmkit_v1_sm9_encrypt, ct, public, id, data);
    assert!(size > 0);
    let ct = &mut ct[..size as usize];
    let mut out = [0xa5; 64];
    assert_eq!(
        call!(gmkit_v1_sm9_decrypt, out, pem, password, id, ct),
        data.len() as i32
    );
    assert_eq!(&out[..data.len()], data);
    assert_eq!(
        call!(gmkit_v1_sm9_decrypt, out, pem, password, other, ct),
        -2
    );
    assert_eq!(out, [0; 64]);
    out.fill(0xa5);
    *ct.last_mut().unwrap() ^= 1;
    assert_eq!(call!(gmkit_v1_sm9_decrypt, out, pem, password, id, ct), -2);
    assert_eq!(out, [0; 64]);

    let point = encryption.encapsulate(id, 32, false)?.ciphertext;
    let mut der = [0; 100];
    let size = call!(gmkit_v1_sm9_kem_to_der, der, point);
    assert!(size > 0);
    let der = &der[..size as usize];
    let mut raw = [0; 65];
    assert_eq!(call!(gmkit_v1_sm9_kem_from_der, raw, der), 65);
    assert_eq!(raw.as_slice(), point);
    Ok(())
}
