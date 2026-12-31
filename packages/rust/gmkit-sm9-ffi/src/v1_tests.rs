//! Boundary tests use only owned, live buffers. Invalid sizes below are
//! rejected before any read or write to the affected range.
use super::v1::*;
use super::{CIPHERTEXT_SIZE, PLAINTEXT_SIZE, SIGNATURE_SIZE, guard};
use std::ptr::{null, null_mut};

#[test]
fn unwind_is_a_failure_status() {
    assert_eq!(guard::<i64>(|| panic!("test")), 0);
    assert_eq!(guard::<i32>(|| panic!("test")), 0);
    assert!(guard::<*mut u8>(|| panic!("test")).is_null());
    guard::<()>(|| panic!("test"));
}

#[test]
fn null_updates_require_active_context_and_correct_mode() {
    unsafe {
        let ctx = gmkit_sm9_sign_ctx_new();
        assert!(ctx > 0);
        assert_eq!(gmkit_sm9_sign_update(ctx, null(), 0), 0);
        assert_eq!(gmkit_sm9_sign_init(ctx), 1);
        assert_eq!(gmkit_sm9_sign_update(ctx, null(), -1), 0);
        assert_eq!(gmkit_sm9_sign_update(ctx, null(), 1), 0);
        assert_eq!(gmkit_sm9_sign_update(ctx, null(), 0), 1);
        assert_eq!(gmkit_sm9_verify_update(ctx, null(), 0), 0);
        assert_eq!(gmkit_sm9_verify_init(ctx), 1);
        assert_eq!(gmkit_sm9_sign_update(ctx, null(), 0), 0);
        assert_eq!(gmkit_sm9_verify_update(ctx, null(), 0), 1);
        gmkit_sm9_sign_ctx_free(ctx);
        gmkit_sm9_sign_ctx_free(ctx);
        assert_eq!(gmkit_sm9_verify_update(ctx, null(), 0), 0);
        assert_eq!(gmkit_sm9_sign_init(ctx), 0);
    }
}

#[test]
fn signature_size_is_fixed_and_finish_is_single_use() {
    let id = b"alice\0smith";
    let n = id.len() as i64;
    let mut sig = [0u8; SIGNATURE_SIZE];
    let mut len = 0;
    let cap = sig.len() as i64;
    unsafe {
        let master = gmkit_sm9_sign_master_key_generate();
        assert!(master > 0);
        assert_eq!(gmkit_sm9_sign_master_key_extract_key(master, null(), 0), 0);
        assert_eq!(
            gmkit_sm9_enc_master_key_extract_key(master, id.as_ptr(), n),
            0
        );
        let key = gmkit_sm9_sign_master_key_extract_key(master, id.as_ptr(), n);
        assert!(key > 0);
        let ctx = gmkit_sm9_sign_ctx_new();
        assert_eq!(gmkit_sm9_sign_init(master), 0);
        assert_eq!(gmkit_sm9_sign_init(ctx), 1);
        assert_eq!(gmkit_sm9_sign_update(ctx, id.as_ptr(), n), 1);
        let ptr = sig.as_mut_ptr();
        assert_eq!(gmkit_sm9_sign_finish(ctx, key, ptr, cap - 1, &mut len), 0);
        assert_eq!(gmkit_sm9_sign_finish(ctx, key, ptr, cap, null_mut()), 0);
        assert_eq!(gmkit_sm9_sign_finish(ctx, master, ptr, cap, &mut len), 0);
        assert_eq!(gmkit_sm9_sign_finish(ctx, key, ptr, cap, &mut len), 1);
        assert!((1..=cap as i32).contains(&len));
        assert_eq!(gmkit_sm9_sign_finish(ctx, key, ptr, cap, &mut len), 0);
        assert_eq!(gmkit_sm9_verify_init(ctx), 1);
        assert_eq!(gmkit_sm9_verify_update(ctx, id.as_ptr(), n), 1);
        assert_eq!(
            gmkit_sm9_verify_finish(ctx, ptr, len.into(), master, id.as_ptr(), n),
            1
        );
        assert_eq!(gmkit_sm9_verify_update(ctx, null(), 0), 0);
        gmkit_sm9_sign_key_free(key);
        gmkit_sm9_sign_master_key_free(master);
        gmkit_sm9_sign_ctx_free(ctx);
    }
}

#[test]
fn fixed_capacity_ibe_never_copies_unauthenticated_data() {
    let id = b"b";
    let msg = [1u8; PLAINTEXT_SIZE + 1];
    let mut ct = [0u8; CIPHERTEXT_SIZE];
    let mut pt = [0xa5; PLAINTEXT_SIZE];
    let (mut ct_len, mut pt_len) = (0, 0);
    let (ct_cap, pt_cap) = (ct.len() as i64, pt.len() as i64);
    unsafe {
        let master = gmkit_sm9_enc_master_key_generate();
        let key = gmkit_sm9_enc_master_key_extract_key(master, id.as_ptr(), 1);
        assert!(key > 0);
        let mut encrypt = |n, cap| {
            gmkit_sm9_encrypt(
                master,
                id.as_ptr(),
                1,
                msg.as_ptr(),
                n,
                ct.as_mut_ptr(),
                cap,
                &mut ct_len,
            )
        };
        assert_eq!(encrypt(0, ct_cap), 0);
        assert_eq!(encrypt(1, ct_cap - 1), 0);
        assert_eq!(encrypt(pt_cap + 1, ct_cap), 0);
        assert_eq!(encrypt(pt_cap, ct_cap), 1);
        let decrypt = |input: &[u8], out: &mut [u8], cap, len: &mut i32| {
            gmkit_sm9_decrypt(
                key,
                id.as_ptr(),
                1,
                input.as_ptr(),
                ct_len.into(),
                out.as_mut_ptr(),
                cap,
                len,
            )
        };
        assert_eq!(decrypt(&ct, &mut pt, pt_cap - 1, &mut pt_len), 0);
        ct[ct_len as usize - 1] ^= 1;
        assert_eq!(decrypt(&ct, &mut pt, pt_cap, &mut pt_len), 0);
        assert_eq!(pt, [0xa5; PLAINTEXT_SIZE]);
        ct[ct_len as usize - 1] ^= 1;
        assert_eq!(decrypt(&ct, &mut pt, pt_cap, &mut pt_len), 1);
        assert_eq!(pt_len as usize, PLAINTEXT_SIZE);
        assert_eq!(pt, msg[..PLAINTEXT_SIZE]);
        gmkit_sm9_enc_key_free(key);
        gmkit_sm9_enc_master_key_free(master);
    }
}
