use std::ptr::{null, null_mut};

use super::keys::{ENC_MASTERS, ENC_USERS};
use super::v2::*;
use gmkit_sm9::EncMaster;

fn master() -> i64 {
    ENC_MASTERS.insert(EncMaster::generate().unwrap()).unwrap()
}

fn extract(h: i64, id: &[u8]) -> i64 {
    ENC_USERS
        .insert(ENC_MASTERS.get(h).unwrap().extract(id).unwrap())
        .unwrap()
}

fn query(op: i32, h: i64, flags: i32, a: &[u8], b: &[u8]) -> i64 {
    let mut size = -1;
    // SAFETY: Caller-owned slices and output slot, no data output.
    let ok = unsafe {
        gmkit_sm9_call(
            op,
            h,
            flags,
            a.as_ptr(),
            a.len() as i64,
            b.as_ptr(),
            b.len() as i64,
            null_mut(),
            0,
            &mut size,
        )
    };
    assert_eq!(ok, i32::from(size > 0));
    assert!(size >= 0);
    size
}

#[test]
fn signing_identity_query_and_match() {
    let id = b"A\x00\xff";
    let key = gmkit_sm9::SignMaster::generate()
        .unwrap()
        .extract(id)
        .unwrap();
    let handle = super::keys::SIGN_USERS.insert(key).unwrap();
    assert_eq!(query(15, handle, 0, id, &[]), 1);
    assert_eq!(call(15, handle, 0, id, &[]).unwrap().as_slice(), &[1]);
    assert_eq!(call(15, handle, 0, b"B", &[]).unwrap().as_slice(), &[0]);
    assert!(call(15, handle, 1, id, &[]).is_none());
    assert!(call(15, handle, 0, &[], &[]).is_none());
    assert!(call(15, handle, 0, id, b"extra").is_none());
    super::keys::SIGN_USERS.remove(handle);
    assert!(call(15, handle, 0, id, &[]).is_none());
}

#[test]
fn invalid_ranges_clear_size_and_never_copy() {
    let mut size = -1;
    let mut dst = [0x7au8; 32];
    let h = master();
    unsafe {
        assert_eq!(gmkit_sm9_abi_version(), 2);
        for n in [-1, 1, i64::MAX] {
            assert_eq!(
                gmkit_sm9_call(
                    12,
                    h,
                    32,
                    null(),
                    n,
                    null(),
                    0,
                    dst.as_mut_ptr(),
                    32,
                    &mut size
                ),
                0
            );
            assert_eq!(size, 0);
        }
        assert_eq!(
            gmkit_sm9_call(
                12,
                h,
                32,
                b"x".as_ptr(),
                1,
                null(),
                0,
                null_mut(),
                0,
                &mut size
            ),
            1
        );
        assert_eq!(size, 65 + 32);
        assert_eq!(
            gmkit_sm9_call(
                12,
                h,
                32,
                b"x".as_ptr(),
                1,
                null(),
                0,
                dst.as_mut_ptr(),
                32,
                &mut size
            ),
            0
        );
        assert_eq!(size, 0);
        assert_eq!(dst, [0x7a; 32]);
        assert_eq!(
            gmkit_sm9_call(
                12,
                h,
                32,
                b"x".as_ptr(),
                1,
                null(),
                0,
                null_mut(),
                0,
                null_mut()
            ),
            0
        );
    }
    ENC_MASTERS.remove(h);
}

#[test]
fn public_pem_and_kem_use_distinct_wire_formats() {
    let h = master();
    let user = extract(h, b"a");
    assert!(call(5, h, 0, b"pass", b"").is_none());
    assert!(call(4, h, 0, b"", b"").is_none());
    assert!(call(4, h, 256, b"pass", b"").is_none());
    for compressed in [false, true] {
        let pem = call(5, h, if compressed { 256 } else { 0 }, b"", b"").unwrap();
        let public = open(5, 0, 0, b"", &pem).unwrap();
        let flags = 1024 | if compressed { 65536 } else { 0 };
        let size = if compressed { 33 } else { 65 };
        assert_eq!(query(12, public, flags, b"a", b""), 1024 + size);
        let result = call(12, public, flags, b"a", b"").unwrap();
        let (point, key) = result.split_at(size as usize);
        let got = call(13, user, 1024, b"a", point).unwrap();
        assert!(got.as_slice() == key);
        let der = gmkit_sm9::kem_to_der(point).unwrap();
        assert!(call(13, user, 1024, b"a", &der).is_none());
        ENC_MASTERS.remove(public);
    }
    for flags in [-1, 0, 1025, 131072 | 1] {
        assert_eq!(query(12, h, flags, b"a", b""), 0);
    }
    ENC_USERS.remove(user);
    ENC_MASTERS.remove(h);
}

#[test]
fn v2_accepts_longer_plaintext_and_rejects_bad_policy_combinations() {
    let h = master();
    let user = extract(h, b"x");
    let msg = [42; 256];
    for scheme in [0, 1, 2, 3, 16] {
        let ct = call(10, h, scheme | 256, b"x", &msg).unwrap();
        let pt = call(11, user, scheme, b"x", &ct).unwrap();
        assert_eq!(msg, pt.as_slice());
        assert!(super::decrypt(user, b"x", &ct).is_none());
        if scheme == 16 {
            assert!(call(11, user, 0, b"x", &ct).is_none());
            assert!(call(11, user, 32, b"x", &ct).is_some());
        }
    }
    for flags in [-1, 4, 17, 32, 34, 512] {
        assert!(call(10, h, flags, b"x", &msg).is_none());
    }
    ENC_USERS.remove(user);
    ENC_MASTERS.remove(h);
}

#[test]
fn size_queries_never_consume_kex_and_real_receive_cannot_replay() {
    let h = master();
    let alice = extract(h, b"a");
    let bob = extract(h, b"b");
    for fail in [false, true] {
        let a = open(20, alice, 32 | 262144 | 65536, b"a", b"b").unwrap();
        let b = open(20, bob, 32 | 262144 | 131072, b"b", b"a").unwrap();
        let ra = call(21, a, 0, b"", b"").unwrap();
        let rb = call(21, b, 0, b"", b"").unwrap();
        assert_eq!((ra.len(), rb.len()), (33, 65));
        assert_eq!(query(22, b, 0, b"bad", b""), 0);
        assert_eq!(query(22, b, 0, &ra, b""), 32);
        assert_eq!(query(22, b, 0, &ra, b""), 32);
        let s1 = call(22, b, 0, &ra, b"").unwrap();
        assert_eq!(query(22, a, 0, &rb, &s1), 64);
        let mut result = call(22, a, 0, &rb, &s1).unwrap();
        assert!(call(22, a, 0, &rb, &s1).is_none());
        let (sk, s2) = result.split_at_mut(32);
        assert_eq!(query(23, b, 0, s2, b""), 32);
        if fail {
            s2[0] ^= 1;
            assert!(call(23, b, 0, s2, b"").is_none());
            s2[0] ^= 1;
        } else {
            assert!(call(23, b, 0, s2, b"").unwrap().as_slice() == sk);
        }
        assert!(call(23, b, 0, s2, b"").is_none());
        close(a);
        close(b);
        close(b);
    }
    ENC_USERS.remove(alice);
    ENC_USERS.remove(bob);
    ENC_MASTERS.remove(h);
}

#[test]
fn size_slot_never_overwrites_an_input_or_output() {
    let mut storage = [0x5454545454545454_i64; 3];
    let before = storage;
    let slot = storage.as_mut_ptr().wrapping_add(1);
    let data = storage.as_mut_ptr().cast::<u8>();
    // SAFETY: All regions are within storage. Intentional partial aliases
    // must be rejected before any region is dereferenced.
    unsafe {
        for out in [null_mut(), data.wrapping_add(16)] {
            assert_eq!(
                gmkit_sm9_call(12, 0, 1, data, 9, null(), 0, out, 8, slot),
                0
            );
            assert_eq!(storage, before);
            assert_eq!(
                gmkit_sm9_call(12, 0, 1, null(), 1, data.wrapping_add(15), 1, out, 8, slot),
                0
            );
            assert_eq!(storage, before);
        }
        assert_eq!(
            gmkit_sm9_call(12, 0, 1, null(), 0, null(), 0, data, 9, slot),
            0
        );
        assert_eq!(storage, before);
    }
}

#[test]
fn bad_ffi_arguments_retire_actual_exchanges_but_never_queries() {
    let h = master();
    let user = extract(h, b"a");
    for op in [22, 23] {
        for bad_len in [false, true] {
            let session = open(20, user, 16, b"a", b"b").unwrap();
            let mut size = -1;
            let mut dst = [0x22_u8; 32];
            // SAFETY: No null pointer may be read or written on these failures.
            unsafe {
                let len = if bad_len { null_mut() } else { &mut size };
                assert_eq!(
                    gmkit_sm9_call(op, session, 0, null(), 1, null(), 0, null_mut(), 0, len),
                    0
                );
                assert_eq!(call(21, session, 0, b"", b"").unwrap().len(), 65);
                assert_eq!(
                    gmkit_sm9_call(
                        op,
                        session,
                        0,
                        null(),
                        1,
                        null(),
                        0,
                        dst.as_mut_ptr(),
                        32,
                        len
                    ),
                    0
                );
            }
            assert_eq!(size, if bad_len { -1 } else { 0 });
            assert_eq!(dst, [0x22; 32]);
            assert!(call(21, session, 0, b"", b"").is_none());
            close(session);
        }
    }
    ENC_USERS.remove(user);
    ENC_MASTERS.remove(h);
}

#[test]
fn compressed_signing_queries_only_peek_and_the_real_call_consumes() {
    use super::keys::SIGN_USERS;
    use super::sign::{self, Mode};
    let master = gmkit_sm9::SignMaster::generate().unwrap();
    let key = SIGN_USERS
        .insert(master.extract(b"Alice").unwrap())
        .unwrap();
    let user = key.to_be_bytes();
    let ctx = sign::new().unwrap();
    assert_eq!(query(14, ctx, 0, &user, &[]), 0);
    sign::init(ctx, Mode::Sign).unwrap();
    sign::update(ctx, Mode::Sign, b"one").unwrap();
    assert_eq!(query(14, ctx, 0, &user, &[]), 72);
    assert_eq!(query(14, ctx, 0, &user, &[]), 72);
    assert!(call(14, ctx, 1, &user, &[]).is_none());
    assert!(call(14, ctx, 0, &user[..7], &[]).is_none());
    assert!(call(14, ctx, 0, &ctx.to_be_bytes(), &[]).is_none());
    sign::update(ctx, Mode::Sign, b"two").unwrap();
    let bytes = call(14, ctx, 0, &user, &[]).unwrap();
    assert_eq!(bytes.len(), 72);
    let mut verifier = gmkit_sm9::SignContext::new();
    verifier.update(b"onetwo").unwrap();
    assert!(verifier.verify(&master, b"Alice", &bytes).unwrap());
    assert!(call(14, ctx, 0, &user, &[]).is_none());
    assert_eq!(query(14, ctx, 0, &user, &[]), 0);
    sign::free(ctx);
    SIGN_USERS.remove(key);
}

#[test]
fn enc_user_identity_matching_checks_embedded_public_master() {
    let h = master();
    let user = extract(h, b"Alice\x00\xff");
    assert_eq!(query(16, user, 0, b"Alice\x00\xff", &[]), 1);
    assert_eq!(
        call(16, user, 0, b"Alice\x00\xff", &[])
            .as_deref()
            .map(Vec::as_slice),
        Some(&[1u8][..])
    );
    assert_eq!(
        call(16, user, 0, b"Bob\x00\xff", &[])
            .as_deref()
            .map(Vec::as_slice),
        Some(&[0u8][..])
    );
    assert!(call(16, user, 1, b"Alice\x00\xff", &[]).is_none());
    assert!(call(16, user, 0, &[], &[]).is_none());
    assert!(call(16, user, 0, b"Alice\x00\xff", &[1]).is_none());
    ENC_USERS.remove(user);
    ENC_MASTERS.remove(h);
}
