//! One-shot C ABI. See include/gmkit.h for ownership and wire conventions.
//! The existing SM9 JNI/FFM ABI is a separate library and remains unchanged.
#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use gmkit::{
    Error,
    sm2::{CipherMode, PrivateKey, PublicKey, SignatureFormat},
    sm3, sm4, sm9, zuc,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use zeroize::Zeroizing;

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
mod wasm;

const INVALID: i32 = -1;
const AUTH: i32 = -2;
const SMALL: i32 = -3;
const RANDOM: i32 = -4;
const PANIC: i32 = -5;
const LIMIT: usize = 16 * 1024 * 1024 + 4096;

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn gmkit_abi_version() -> u32 {
    1
}

fn status(error: Error) -> i32 {
    match error {
        Error::RandomUnavailable => RANDOM,
        Error::AuthenticationFailed | Error::InvalidSignature | Error::InvalidPadding => AUTH,
        _ => INVALID,
    }
}

fn sm9_error(error: sm9::Error) -> Error {
    match error {
        sm9::Error::Randomness => Error::RandomUnavailable,
        sm9::Error::Authentication => Error::AuthenticationFailed,
        _ => Error::InvalidInput,
    }
}

// Keep encrypted user key failures indistinguishable across the raw and
// message APIs, including malformed keys and incorrect passwords.
fn sign_user(pem: &[u8], password: &[u8]) -> gmkit::Result<sm9::SignUser> {
    sm9::SignUser::from_pem(pem, password).map_err(|_| Error::AuthenticationFailed)
}

fn enc_user(pem: &[u8], password: &[u8]) -> gmkit::Result<sm9::EncUser> {
    sm9::EncUser::from_pem(pem, password).map_err(|_| Error::AuthenticationFailed)
}

fn region(ptr: *const u8, len: u32) -> Option<std::ops::Range<usize>> {
    if len == 0 {
        return Some(0..0);
    }
    let start = ptr as usize;
    if ptr.is_null() || len as usize > LIMIT {
        return None;
    }
    let end = start.checked_add(len as usize)?;
    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    if !wasm::contains(start, end) {
        return None;
    }
    Some(start..end)
}

type Bytes = Zeroizing<Vec<u8>>;

// SAFETY: native callers must provide live, readable input regions and a
// writable, exclusively owned output region. Null is allowed only for len=0.
// No Rust borrow escapes this call. Wasm ranges use a reserved scratch area.
#[allow(unsafe_code)]
unsafe fn invoke<const N: usize>(
    args: [(*const u8, u32); N],
    out: *mut u8,
    capacity: u32,
    operation: impl FnOnce([&[u8]; N]) -> gmkit::Result<Bytes>,
) -> i32 {
    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    let _guard = match wasm::Call::enter() {
        Ok(v) => v,
        Err(code) => return code,
    };
    let Some(dst) = region(out, capacity) else {
        return INVALID;
    };
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut inputs: [&[u8]; N] = [&[]; N];
        for ((ptr, len), input) in args.into_iter().zip(&mut inputs) {
            let src = region(ptr, len).ok_or(INVALID)?;
            if src.start < dst.end && dst.start < src.end {
                return Err(INVALID);
            }
            if len != 0 {
                // SAFETY: validated non-empty, bounded input under the ABI contract.
                *input = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
            }
        }
        let bytes = operation(inputs).map_err(status)?;
        if bytes.len() > capacity as usize {
            return Err(SMALL);
        }
        Ok(bytes)
    }));
    // The inputs are no longer borrowed, including on overlap and unwind.
    // C callers may pass an uninitialized output array. Write raw bytes before
    // exposing anything to the caller, without constructing a Rust reference.
    if capacity != 0 {
        // SAFETY: the destination was validated above and is exclusively writable.
        unsafe { out.write_bytes(0, capacity as usize) };
    }
    match result {
        Ok(Ok(bytes)) => {
            if !bytes.is_empty() {
                // SAFETY: the returned Vec is separately owned and fits the output.
                unsafe { bytes.as_ptr().copy_to_nonoverlapping(out, bytes.len()) };
            }
            bytes.len() as i32
        }
        Ok(Err(code)) => code,
        Err(_) => PANIC,
    }
}

// The same list drives both the flat C signature and the checked Rust slices.
// Integer selectors always precede pointer/length pairs.
macro_rules! export {
    ($name:ident ($($val:ident),*) [$($arg:ident : $size:ident),*] $body:block) => {
        /// # Safety
        /// Follow the pointer and lifetime contract in include/gmkit.h.
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            $($val:u32,)* $($arg:*const u8,$size:u32,)* out:*mut u8,capacity:u32
        )->i32 {
            // SAFETY: the public caller supplies the documented buffer contract.
            unsafe { invoke([$(( $arg,$size )),*],out,capacity,|[$($arg),*]|$body) }
        }
    };
}

mod message;
pub use message::*;

export!(gmkit_v1_sm3() [data:n] {
    Ok(Zeroizing::new(sm3::digest(data).to_vec()))
});
export!(gmkit_v1_hmac_sm3() [key:k,data:n] {
    Ok(Zeroizing::new(sm3::hmac(key,data)?.to_vec()))
});
export!(gmkit_v1_hkdf_sm3(length) [ikm:k,salt:s,info:i] {
    sm3::hkdf(ikm,salt,info,length as usize)
});
export!(gmkit_v1_zuc128() [key:k,iv:i,data:n] {
    zuc::encrypt(key,iv,data).map(Zeroizing::new)
});
fn radio(count: u32, bearer: u32, direction: u32) -> gmkit::Result<zuc::Radio> {
    zuc::Radio::new(
        count,
        bearer.try_into().map_err(|_| Error::InvalidInput)?,
        direction.try_into().map_err(|_| Error::InvalidInput)?,
    )
}
export!(gmkit_v1_eea3(count,bearer,direction,bits) [key:k,data:n] {
    radio(count,bearer,direction)?.eea3_encrypt(key,data,bits as usize).map(Zeroizing::new)
});
export!(gmkit_v1_eia3(count,bearer,direction,bits) [key:k,data:n] {
    Ok(Zeroizing::new(radio(count,bearer,direction)?.eia3(key,data,bits as usize)?.to_vec()))
});

fn options<'a>(
    key: &[u8],
    mode: u32,
    padding: u32,
    tag_len: u32,
    iv: &'a [u8],
    aad: &'a [u8],
) -> gmkit::Result<sm4::Options<'a>> {
    use sm4::{Mode, Padding};
    let mode = match mode {
        1 => Mode::Ecb,
        2 => Mode::Cbc,
        3 => Mode::Ctr,
        4 => Mode::Cfb,
        5 => Mode::Ofb,
        6 => Mode::Gcm,
        7 => Mode::Ccm,
        _ => return Err(Error::InvalidInput),
    };
    let padding = match padding {
        0 => Padding::None,
        1 => Padding::Pkcs7,
        2 => Padding::Zero,
        _ => return Err(Error::InvalidInput),
    };
    // Validate the caller's parameters before splitting ciphertext || tag.
    // Only a short input with valid parameters is an authentication failure.
    if key.len() != sm4::KEY_SIZE {
        return Err(Error::InvalidKey);
    }
    let tag_len = match mode {
        Mode::Gcm if !(12..=16).contains(&iv.len()) => return Err(Error::InvalidIv),
        Mode::Ccm if !(7..=13).contains(&iv.len()) => return Err(Error::InvalidIv),
        Mode::Gcm if (12..=16).contains(&tag_len) => Some(tag_len as usize),
        Mode::Ccm if (4..=16).contains(&tag_len) && tag_len.is_multiple_of(2) => {
            Some(tag_len as usize)
        }
        Mode::Gcm | Mode::Ccm => return Err(Error::InvalidTag),
        _ if tag_len == 0 => None,
        _ => return Err(Error::InvalidTag),
    };
    Ok(sm4::Options {
        mode,
        padding,
        tag_len,
        iv,
        aad,
    })
}

export!(gmkit_v1_sm4_encrypt(mode,padding,tag_len) [key:k,iv:i,aad:a,data:n] {
    let mut c=sm4::encrypt(key,data,options(key,mode,padding,tag_len,iv,aad)?)?;
    if let Some(tag)=c.tag { c.ciphertext.extend_from_slice(&tag); }
    Ok(Zeroizing::new(c.ciphertext))
});
export!(gmkit_v1_sm4_decrypt(mode,padding,tag_len) [key:k,iv:i,aad:a,data:n] {
    let params=options(key,mode,padding,tag_len,iv,aad)?;
    let (ciphertext,tag)=match params.tag_len {
        Some(len)=>{
            let split=data.len().checked_sub(len).ok_or(Error::AuthenticationFailed)?;
            let (ct,t)=data.split_at(split); (ct,Some(t))
        }
        None=>(data,None),
    };
    sm4::decrypt(key,ciphertext,tag,params).map(Zeroizing::new)
});

export!(gmkit_v1_sm2_generate() [] {
    Ok(Zeroizing::new(PrivateKey::generate()?.to_bytes().to_vec()))
});
export!(gmkit_v1_sm2_public() [key:k] {
    Ok(Zeroizing::new(PrivateKey::from_bytes(key)?.public_key().to_sec1(false)))
});
export!(gmkit_v1_sm2_sign() [key:k,id:i,data:n] {
    PrivateKey::from_bytes(key)?.sign(data,id,SignatureFormat::Raw).map(Zeroizing::new)
});
fn verified(ok: bool) -> gmkit::Result<Bytes> {
    if ok {
        Ok(Zeroizing::new(vec![1]))
    } else {
        Err(Error::AuthenticationFailed)
    }
}
export!(gmkit_v1_sm2_verify() [key:k,id:i,data:n,sig:s] {
    verified(PublicKey::from_sec1(key)?.verify(data,id,sig,SignatureFormat::Raw)?)
});
export!(gmkit_v1_sm2_encrypt() [key:k,data:n] {
    PublicKey::from_sec1(key)?.encrypt(data,CipherMode::C1C3C2).map(Zeroizing::new)
});
export!(gmkit_v1_sm2_decrypt() [key:k,data:n] {
    PrivateKey::from_bytes(key)?.decrypt(data,CipherMode::C1C3C2).map_err(|_|Error::AuthenticationFailed)
});

export!(gmkit_v1_sm9_kem_to_der() [point:n] {
    sm9::kem_to_der(point).map(Zeroizing::new).map_err(sm9_error)
});
export!(gmkit_v1_sm9_kem_from_der() [der:n] {
    sm9::kem_from_der(der).map(Zeroizing::new).map_err(sm9_error)
});
export!(gmkit_v1_sm9_verify() [pem:p,id:i,data:n,sig:s] {
    let master=sm9::SignMaster::from_public_pem(pem).map_err(sm9_error)?;
    let mut ctx=sm9::SignContext::new();
    ctx.update(data).map_err(sm9_error)?;
    verified(ctx.verify(&master,id,sig).map_err(sm9_error)?)
});
export!(gmkit_v1_sm9_sign() [pem:p,password:w,data:n] {
    let key=sign_user(pem,password)?;
    let mut ctx=sm9::SignContext::new();
    ctx.update(data).map_err(sm9_error)?;
    ctx.sign(&key).map(Zeroizing::new).map_err(sm9_error)
});
export!(gmkit_v1_sm9_encrypt() [pem:p,id:i,data:n] {
    let key=sm9::EncMaster::from_public_pem(pem).map_err(sm9_error)?;
    key.encrypt(id,data,sm9::EncryptOptions::default()).map(Zeroizing::new).map_err(sm9_error)
});
export!(gmkit_v1_sm9_decrypt() [pem:p,password:w,id:i,data:n] {
    let key=enc_user(pem,password)?;
    key.decrypt(id,data,sm9::DecryptOptions::default()).map(Zeroizing::new).map_err(sm9_error)
});

#[cfg(all(test, panic = "unwind"))]
#[test]
#[allow(unsafe_code)]
fn unwinding_does_not_cross_the_native_boundary() {
    let mut output = [0xa5; 32];
    // SAFETY: no inputs, output covers the entire writable array.
    let status = unsafe { invoke([], output.as_mut_ptr(), 32, |_| panic!("test unwind")) };
    assert_eq!(status, PANIC);
    assert_eq!(output, [0; 32]);
}
