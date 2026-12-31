//! JNI byte arrays are never pinned while the core runs. Each incoming slice
//! is copied once from Java and scrubbed on return, including on unwinding.
use gmkit_sm9::{EncMaster, SignMaster};
use jni_sys::{JNIEnv, JNINativeInterface__1_2, jbyteArray, jclass};
use zeroize::Zeroizing;

use crate::keys::{ENC_MASTERS, ENC_USERS, Kind, SIGN_MASTERS, SIGN_USERS};
use crate::sign::{self, Mode};
use crate::v2;

struct Env<'a> {
    raw: *mut JNIEnv,
    api: &'a JNINativeInterface__1_2,
}

#[allow(unsafe_code)]
impl Env<'_> {
    /// # Safety
    /// The JVM supplies a JNI 1.2+ table and valid local references for the
    /// current thread. No Env or array handle may escape the native call.
    unsafe fn new(raw: *mut JNIEnv) -> Option<Self> {
        // SAFETY: The VM provides a JNI table for the duration of this call.
        let table = unsafe { *raw.as_ref()? };
        if table.is_null() {
            return None;
        }
        // SAFETY: Only the 1.2 prefix is accessed, even on newer JVMs.
        let api = unsafe { &(*table).v1_2 };
        Some(Self { raw, api })
    }

    fn check(&self) -> Option<()> {
        // SAFETY: Only invoked on this call's original JNI thread. Preserve
        // any pending Java exception, issuing no further requests on failure.
        let pending = unsafe { (self.api.ExceptionCheck)(self.raw) };
        (!pending).then_some(())
    }

    fn length(&self, array: jbyteArray) -> Option<i32> {
        if array.is_null() {
            return None;
        }
        // SAFETY: The caller's method descriptor guarantees a byte[] argument.
        let n = unsafe { (self.api.GetArrayLength)(self.raw, array) };
        self.check()?;
        Some(n)
    }

    fn bytes(&self, array: jbyteArray) -> Option<Zeroizing<Vec<u8>>> {
        self.read(array, 0, None, i32::MAX as usize)
    }

    fn read(
        &self,
        array: jbyteArray,
        offset: i32,
        count: Option<i32>,
        limit: usize,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let size = self.length(array)?;
        let len = count.unwrap_or(size);
        if offset < 0 || len < 0 || len as usize > limit || offset > size.checked_sub(len)? {
            return None;
        }
        let mut dst = Zeroizing::new(Vec::<u8>::new());
        if len != 0 {
            dst.try_reserve_exact(len as usize).ok()?;
            dst.resize(len as usize, 0);
            // SAFETY: Bounds were checked without offset + length overflow,
            // and dst owns len writable bytes.
            unsafe {
                (self.api.GetByteArrayRegion)(
                    self.raw,
                    array,
                    offset,
                    len,
                    dst.as_mut_ptr().cast(),
                );
            }
            self.check()?;
        }
        Some(dst)
    }

    fn output(&self, data: &[u8]) -> Option<jbyteArray> {
        if data.is_empty() {
            return None;
        }
        let n = i32::try_from(data.len()).ok()?;
        // SAFETY: The positive size fits in a jsize.
        let array = unsafe { (self.api.NewByteArray)(self.raw, n) };
        self.check()?;
        if array.is_null() {
            return None;
        }
        // SAFETY: Both buffers have exactly n bytes. JNI copies synchronously.
        unsafe { (self.api.SetByteArrayRegion)(self.raw, array, 0, n, data.as_ptr().cast()) };
        self.check()?;
        Some(array)
    }
}

macro_rules! jni_entry {
    ($class:ident, $env:ident, fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $result:ty $body:block) => {
        #[allow(unsafe_code, non_snake_case)]
        #[unsafe(export_name = concat!("Java_cn_gmkit_sm9_", stringify!($class), "_", stringify!($name)))]
        unsafe extern "system" fn $name(raw: *mut JNIEnv, _class: jclass, $($arg: $ty),*) -> $result {
            crate::guard(|| {
                // SAFETY: Entry point is invoked as a static native method by the VM.
                let $env = unsafe { Env::new(raw)? };
                $env.check()?;
                $body
            })
        }
    };
}

macro_rules! private_pem {
    ($export:ident, $import:ident, $kind:ident) => {
        jni_entry! { SM9NativeBridge, env,
            fn $export(h: i64, pass: jbyteArray, file: jbyteArray) -> i32 {
                Kind::$kind.write(h, &env.bytes(pass)?, &env.bytes(file)?)
            }
        }
        jni_entry! { SM9NativeBridge, env,
            fn $import(pass: jbyteArray, file: jbyteArray) -> i64 {
                Kind::$kind.read(&env.bytes(pass)?, &env.bytes(file)?)
            }
        }
    };
}

macro_rules! key_family {
    ($master:ident, $masters:ident, $users:ident, $public:ident,
     $generate:ident, $free:ident, $export:ident, $import:ident, $extract:ident, $free_user:ident) => {
        jni_entry! { SM9NativeBridge, env, fn $generate() -> i64 {
            $masters.insert($master::generate().ok()?)
        } }
        jni_entry! { SM9NativeBridge, env, fn $free(h: i64) -> () {
            $masters.remove(h);
            Some(())
        } }
        jni_entry! { SM9NativeBridge, env, fn $export(h: i64, file: jbyteArray) -> i32 {
            Kind::$public.write(h, &[], &env.bytes(file)?)
        } }
        jni_entry! { SM9NativeBridge, env, fn $import(file: jbyteArray) -> i64 {
            Kind::$public.read(&[], &env.bytes(file)?)
        } }
        jni_entry! { SM9NativeBridge, env, fn $extract(h: i64, id: jbyteArray) -> i64 {
            $users.insert($masters.get(h)?.extract(&env.bytes(id)?).ok()?)
        } }
        jni_entry! { SM9NativeBridge, env, fn $free_user(h: i64) -> () {
            $users.remove(h);
            Some(())
        } }
    };
}

key_family!(
    SignMaster,
    SIGN_MASTERS,
    SIGN_USERS,
    SignPublic,
    sm9SignMasterKeyGenerate,
    sm9SignMasterKeyFree,
    sm9SignMasterPublicKeyToPem0,
    sm9SignMasterPublicKeyFromPem0,
    sm9SignMasterKeyExtractKey,
    sm9SignKeyFree
);
key_family!(
    EncMaster,
    ENC_MASTERS,
    ENC_USERS,
    EncPublic,
    sm9EncMasterKeyGenerate,
    sm9EncMasterKeyFree,
    sm9EncMasterPublicKeyToPem0,
    sm9EncMasterPublicKeyFromPem0,
    sm9EncMasterKeyExtractKey,
    sm9EncKeyFree
);
private_pem!(
    sm9SignMasterKeyInfoEncryptToPem0,
    sm9SignMasterKeyInfoDecryptFromPem0,
    SignPrivate
);
private_pem!(
    sm9SignKeyInfoEncryptToPem0,
    sm9SignKeyInfoDecryptFromPem0,
    SignUser
);
private_pem!(
    sm9EncMasterKeyInfoEncryptToPem0,
    sm9EncMasterKeyInfoDecryptFromPem0,
    EncPrivate
);
private_pem!(
    sm9EncKeyInfoEncryptToPem0,
    sm9EncKeyInfoDecryptFromPem0,
    EncUser
);

jni_entry! { SM9NativeBridge, env, fn sm9SignCtxNew() -> i64 { sign::new() } }
jni_entry! { SM9NativeBridge, env, fn sm9SignCtxFree(h: i64) -> () { sign::free(h); Some(()) } }
jni_entry! { SM9NativeBridge, env, fn sm9SignInit(h: i64) -> i32 { sign::init(h, Mode::Sign) } }
jni_entry! { SM9NativeBridge, env, fn sm9VerifyInit(h: i64) -> i32 { sign::init(h, Mode::Verify) } }

jni_entry! { SM9NativeBridge, env,
    fn sm9SignUpdate(h: i64, data: jbyteArray, offset: i32, len: i32) -> i32 {
        sign::update(h, Mode::Sign, &env.read(data, offset, Some(len), i32::MAX as usize)?)
    }
}
jni_entry! { SM9NativeBridge, env,
    fn sm9VerifyUpdate(h: i64, data: jbyteArray, offset: i32, len: i32) -> i32 {
        sign::update(h, Mode::Verify, &env.read(data, offset, Some(len), i32::MAX as usize)?)
    }
}
jni_entry! { SM9NativeBridge, env,
    fn sm9SignFinish(h: i64, user: i64) -> jbyteArray {
        env.output(&sign::sign(h, user)?)
    }
}
jni_entry! { SM9NativeBridge, env,
    fn sm9VerifyFinish(h: i64, sig: jbyteArray, master: i64, id: jbyteArray) -> i32 {
        sign::verify(h, &env.bytes(sig)?, master, &env.bytes(id)?)
    }
}
jni_entry! { SM9NativeBridge, env,
    fn sm9Encrypt(h: i64, id: jbyteArray, plain: jbyteArray) -> jbyteArray {
        env.output(&crate::encrypt(h, &env.bytes(id)?, &env.read(plain, 0, None, crate::PLAINTEXT_SIZE)?)?)
    }
}
jni_entry! { SM9NativeBridge, env,
    fn sm9Decrypt(h: i64, id: jbyteArray, ct: jbyteArray) -> jbyteArray {
        env.output(&crate::decrypt(h, &env.bytes(id)?, &env.read(ct, 0, None, crate::CIPHERTEXT_SIZE)?)?)
    }
}

jni_entry! { SM9NativeBridgeV2, env, fn sm9AbiVersion() -> i32 { Some(v2::ABI) } }
jni_entry! { SM9NativeBridgeV2, env,
    fn sm9Open(op: i32, h: i64, flags: i32, a: jbyteArray, b: jbyteArray) -> i64 {
        let max = if op == 20 { i32::MAX as usize } else { crate::files::PEM_LIMIT };
        v2::open(op, h, flags, &env.bytes(a)?, &env.read(b, 0, None, max)?)
    }
}
jni_entry! { SM9NativeBridgeV2, env,
    fn sm9Call(op: i32, h: i64, flags: i32, a: jbyteArray, b: jbyteArray) -> jbyteArray {
        v2::transfer(op, h, || {
            let max = match op {
                10 => gmkit_sm9::MAX_SINGLE_IBE_PLAINTEXT_BYTES,
                11 => gmkit_sm9::MAX_SINGLE_IBE_CIPHERTEXT_BYTES,
                13 => 65,
                22 => 32,
                _ => 0,
            };
            let b = env.read(b, 0, None, max)?;
            env.output(&v2::call(op, h, flags, &env.bytes(a)?, &b)?)
        })
    }
}
jni_entry! { SM9NativeBridgeV2, env, fn sm9Close(h: i64) -> () { v2::close(h); Some(()) } }

#[cfg(feature = "panic-test")]
jni_entry! { SM9FfiTest, env, fn sm9Panic(h: i64) -> i32 { sign::panic_with_lock(h) } }
