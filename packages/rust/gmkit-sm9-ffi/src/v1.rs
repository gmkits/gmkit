//! The thirty v1 C descriptors match the original Java 22 FFM binding.
use gmkit_sm9::{EncMaster, SignMaster};

use crate::boundary::{bytes, c_entry, copy, valid_buffer, valid_size};
use crate::keys::{ENC_MASTERS, ENC_USERS, Kind, SIGN_MASTERS, SIGN_USERS};
use crate::sign::{self, Mode};
use crate::{CIPHERTEXT_SIZE, PLAINTEXT_SIZE, SIGNATURE_SIZE};

macro_rules! private_pem {
    ($export:ident, $import:ident, $kind:ident) => {
        c_entry! {
            fn $export(h: i64, pass: *const u8, pass_len: i64, file: *const u8, file_len: i64) -> i32 {
                // SAFETY: Input ranges are borrowed only during the foreign call.
                let (pass, file) = unsafe { (bytes(pass, pass_len)?, bytes(file, file_len)?) };
                Kind::$kind.write(h, pass, file)
            }
        }
        c_entry! {
            fn $import(pass: *const u8, pass_len: i64, file: *const u8, file_len: i64) -> i64 {
                // SAFETY: Input ranges are borrowed only during the foreign call.
                let (pass, file) = unsafe { (bytes(pass, pass_len)?, bytes(file, file_len)?) };
                Kind::$kind.read(pass, file)
            }
        }
    };
}

macro_rules! key_family {
    ($master:ident, $masters:ident, $users:ident, $public:ident,
     $generate:ident, $free:ident, $export:ident, $import:ident, $extract:ident, $free_user:ident) => {
        c_entry! { fn $generate() -> i64 { $masters.insert($master::generate().ok()?) } }
        c_entry! { fn $free(h: i64) -> () { $masters.remove(h); Some(()) } }
        c_entry! {
            fn $export(h: i64, file: *const u8, file_len: i64) -> i32 {
                // SAFETY: The path is borrowed only during this call.
                Kind::$public.write(h, &[], unsafe { bytes(file, file_len)? })
            }
        }
        c_entry! {
            fn $import(file: *const u8, file_len: i64) -> i64 {
                // SAFETY: The path is borrowed only during this call.
                Kind::$public.read(&[], unsafe { bytes(file, file_len)? })
            }
        }
        c_entry! {
            fn $extract(h: i64, id: *const u8, id_len: i64) -> i64 {
                if id_len <= 0 {
                    return None;
                }
                // SAFETY: The identity is a byte sequence, not a C string.
                let id = unsafe { bytes(id, id_len)? };
                $users.insert($masters.get(h)?.extract(id).ok()?)
            }
        }
        c_entry! { fn $free_user(h: i64) -> () { $users.remove(h); Some(()) } }
    };
}

key_family!(
    SignMaster,
    SIGN_MASTERS,
    SIGN_USERS,
    SignPublic,
    gmkit_sm9_sign_master_key_generate,
    gmkit_sm9_sign_master_key_free,
    gmkit_sm9_sign_master_public_key_to_pem,
    gmkit_sm9_sign_master_public_key_from_pem,
    gmkit_sm9_sign_master_key_extract_key,
    gmkit_sm9_sign_key_free
);
key_family!(
    EncMaster,
    ENC_MASTERS,
    ENC_USERS,
    EncPublic,
    gmkit_sm9_enc_master_key_generate,
    gmkit_sm9_enc_master_key_free,
    gmkit_sm9_enc_master_public_key_to_pem,
    gmkit_sm9_enc_master_public_key_from_pem,
    gmkit_sm9_enc_master_key_extract_key,
    gmkit_sm9_enc_key_free
);
private_pem!(
    gmkit_sm9_sign_master_key_info_encrypt_to_pem,
    gmkit_sm9_sign_master_key_info_decrypt_from_pem,
    SignPrivate
);
private_pem!(
    gmkit_sm9_sign_key_info_encrypt_to_pem,
    gmkit_sm9_sign_key_info_decrypt_from_pem,
    SignUser
);
private_pem!(
    gmkit_sm9_enc_master_key_info_encrypt_to_pem,
    gmkit_sm9_enc_master_key_info_decrypt_from_pem,
    EncPrivate
);
private_pem!(
    gmkit_sm9_enc_key_info_encrypt_to_pem,
    gmkit_sm9_enc_key_info_decrypt_from_pem,
    EncUser
);

c_entry! { fn gmkit_sm9_sign_ctx_new() -> i64 { sign::new() } }
c_entry! { fn gmkit_sm9_sign_ctx_free(h: i64) -> () { sign::free(h); Some(()) } }
c_entry! { fn gmkit_sm9_sign_init(h: i64) -> i32 { sign::init(h, Mode::Sign) } }
c_entry! { fn gmkit_sm9_verify_init(h: i64) -> i32 { sign::init(h, Mode::Verify) } }

c_entry! {
    fn gmkit_sm9_sign_update(h: i64, data: *const u8, len: i64) -> i32 {
        // SAFETY: A zero-length update accepts NULL without dereferencing it.
        sign::update(h, Mode::Sign, unsafe { bytes(data, len)? })
    }
}
c_entry! {
    fn gmkit_sm9_verify_update(h: i64, data: *const u8, len: i64) -> i32 {
        // SAFETY: The borrowed data is only used before this call returns.
        sign::update(h, Mode::Verify, unsafe { bytes(data, len)? })
    }
}

c_entry! {
    fn gmkit_sm9_sign_finish(ctx: i64, key: i64, sig: *mut u8, cap: i64, len: *mut i32) -> i32 {
        if cap < SIGNATURE_SIZE as i64 || !valid_size(len, &[]) || !valid_buffer(sig, cap, len, &[]) {
            return None;
        }
        let data = sign::sign(ctx, key)?;
        // SAFETY: Checked fixed capacity, alignment and disjoint output slots.
        unsafe { copy(sig, cap, len, &data) }
    }
}
c_entry! {
    fn gmkit_sm9_verify_finish(ctx: i64, sig: *const u8, sig_len: i64, master: i64, id: *const u8, id_len: i64) -> i32 {
        // SAFETY: Both input ranges are read-only and scoped to this call.
        let (sig, id) = unsafe { (bytes(sig, sig_len)?, bytes(id, id_len)?) };
        sign::verify(ctx, sig, master, id)
    }
}

macro_rules! ibe {
    ($name:ident, $op:ident, $min_cap:ident) => {
        c_entry! {
            fn $name(h: i64, id: *const u8, id_len: i64, input: *const u8, input_len: i64,
                     out: *mut u8, cap: i64, len: *mut i32) -> i32 {
                // SAFETY: Both inputs remain live throughout this call.
                let (id, input) = unsafe { (bytes(id, id_len)?, bytes(input, input_len)?) };
                let inputs = [id, input];
                if cap < $min_cap as i64 || !valid_size(len, &inputs) || !valid_buffer(out, cap, len, &inputs) {
                    return None;
                }
                let data = crate::$op(h, id, input)?;
                // SAFETY: Checked fixed capacity, disjoint regions and length alignment.
                unsafe { copy(out, cap, len, &data) }
            }
        }
    };
}
ibe!(gmkit_sm9_encrypt, encrypt, CIPHERTEXT_SIZE);
ibe!(gmkit_sm9_decrypt, decrypt, PLAINTEXT_SIZE);

#[cfg(feature = "panic-test")]
c_entry! { fn gmkit_sm9_test_panic(h: i64) -> i32 { sign::panic_with_lock(h) } }
