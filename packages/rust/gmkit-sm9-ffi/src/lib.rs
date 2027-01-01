//! Single native library for GMKit SM9. See include/gmkitsm9.h for ABI contracts.
#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]

mod boundary;
mod files;
mod handles;
mod jni;
mod keys;
mod sign;
mod v1;
mod v2;

use std::panic::{AssertUnwindSafe, catch_unwind};
use zeroize::Zeroizing;

// v1 buffer sizes are ABI constants from GmSSL 3.1.1 sm9.h, independent
// of the current implementation's actual message sizes.
const SIGNATURE_SIZE: usize = 104;
const PLAINTEXT_SIZE: usize = 255;
const CIPHERTEXT_SIZE: usize = 367;

fn guard<T: Default>(call: impl FnOnce() -> Option<T>) -> T {
    // Mutable operations run either under a poisoning lock or on an owned
    // single-use context. A panic cannot make partially changed state reusable.
    catch_unwind(AssertUnwindSafe(call))
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn encrypt(h: i64, id: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    if id.is_empty() || msg.is_empty() || msg.len() > PLAINTEXT_SIZE {
        return None;
    }
    let ct = keys::ENC_MASTERS.get(h)?.encrypt_legacy(id, msg).ok()?;
    (!ct.is_empty() && ct.len() <= CIPHERTEXT_SIZE).then_some(ct)
}

fn decrypt(h: i64, id: &[u8], ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if id.is_empty() || ct.is_empty() || ct.len() > CIPHERTEXT_SIZE {
        return None;
    }
    let msg = Zeroizing::new(keys::ENC_USERS.get(h)?.decrypt_legacy(id, ct).ok()?);
    (!msg.is_empty() && msg.len() <= PLAINTEXT_SIZE).then_some(msg)
}

#[cfg(test)]
#[allow(unsafe_code)]
mod v1_tests;

#[cfg(test)]
#[allow(unsafe_code)]
mod v2_tests;
