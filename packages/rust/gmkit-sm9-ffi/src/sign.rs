use gmkit_sm9::SignContext;
use std::sync::Mutex;

use crate::handles::Registry;
use crate::keys::{SIGN_MASTERS, SIGN_USERS};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Sign,
    Verify,
}

type Context = Mutex<Option<(Mode, SignContext)>>;
static CONTEXTS: Registry<Context> = Registry::new();

pub(crate) fn new() -> Option<i64> {
    CONTEXTS.insert(Mutex::new(None))
}

pub(crate) fn free(h: i64) {
    CONTEXTS.remove(h);
}

pub(crate) fn init(h: i64, mode: Mode) -> Option<i32> {
    // Never recover a poisoned mutable context after an unwinding panic.
    *CONTEXTS.get(h)?.lock().ok()? = Some((mode, SignContext::new()));
    Some(1)
}

pub(crate) fn update(h: i64, mode: Mode, data: &[u8]) -> Option<i32> {
    let entry = CONTEXTS.get(h)?;
    let mut active = entry.lock().ok()?;
    let (current, ctx) = active.as_mut()?;
    if *current != mode {
        return None;
    }
    if !data.is_empty() && ctx.update(data).is_err() {
        *active = None;
        return None;
    }
    Some(1)
}

fn finish(h: i64, mode: Mode) -> Option<SignContext> {
    let entry = CONTEXTS.get(h)?;
    let mut active = entry.lock().ok()?;
    if active.as_ref()?.0 != mode {
        return None;
    }
    // Move the context out before calling into the core. Even a failure
    // consumes this operation, while preflight errors allow a retry.
    Some(active.take()?.1)
}

pub(crate) fn sign(h: i64, key: i64) -> Option<Vec<u8>> {
    let user = SIGN_USERS.get(key)?;
    finish(h, Mode::Sign)?.sign(&user).ok()
}

/// Check the signing context without consuming the message or sampling.
pub(crate) fn check_signing(h: i64) -> Option<()> {
    let entry = CONTEXTS.get(h)?;
    let active = entry.lock().ok()?;
    (active.as_ref()?.0 == Mode::Sign).then_some(())
}

pub(crate) fn compressed(h: i64, key: i64) -> Option<Vec<u8>> {
    let user = SIGN_USERS.get(key)?;
    finish(h, Mode::Sign)?.sign_compressed(&user).ok()
}

pub(crate) fn verify(h: i64, sig: &[u8], master: i64, id: &[u8]) -> Option<i32> {
    if sig.is_empty() || id.is_empty() {
        return None;
    }
    let mpk = SIGN_MASTERS.get(master)?;
    let valid = finish(h, Mode::Verify)?.verify(&mpk, id, sig).ok()?;
    Some(i32::from(valid))
}

#[cfg(feature = "panic-test")]
pub(crate) fn panic_with_lock(h: i64) -> Option<i32> {
    let entry = CONTEXTS.get(h)?;
    let _active = entry.lock().ok()?;
    panic!("deliberate panic in the SM9 native boundary test")
}
