//! The host may pass pointers only inside this instance's single scratch area.
use std::cell::{Cell, UnsafeCell};
use std::sync::OnceLock;
use zeroize::Zeroize;

const CAPACITY: usize = 1024 * 1024;
thread_local! {
    // A static zero-initialized area avoids allocating from a host-controlled length.
    static BUFFER: UnsafeCell<[u8; CAPACITY]> = const { UnsafeCell::new([0; CAPACITY]) };
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn gmkit_v1_buffer() -> *mut u8 {
    BUFFER.with(|v| v.get().cast())
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn gmkit_v1_capacity() -> u32 {
    CAPACITY as u32
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn gmkit_v1_clear() {
    if !BUSY.get() {
        // SAFETY: single-threaded Wasm, no live GMKit call on this thread.
        BUFFER.with(|v| unsafe { (&mut *v.get()).zeroize() });
    }
}

pub(super) fn contains(start: usize, end: usize) -> bool {
    let base = gmkit_v1_buffer() as usize;
    start >= base && end <= base + CAPACITY
}

#[allow(unsafe_code)]
#[link(wasm_import_module = "gmkit")]
unsafe extern "C" {
    fn fill_random(dst: *mut u8, len: u32) -> i32;
}

#[allow(unsafe_code)]
fn draw(bytes: &mut [u8]) -> Option<usize> {
    let len = u32::try_from(bytes.len()).ok()?;
    // SAFETY: the trusted host may write only this temporary allocation and
    // must return synchronously without retaining a pointer or re-entering us.
    let written = unsafe { fill_random(bytes.as_mut_ptr(), len) };
    usize::try_from(written).ok().filter(|&n| n == bytes.len())
}

pub(super) struct Call;

impl Call {
    pub(super) fn enter() -> Result<Self, i32> {
        if BUSY.replace(true) {
            return Err(super::INVALID);
        }
        let guard = Self;
        static READY: OnceLock<bool> = OnceLock::new();
        if !READY.get_or_init(|| {
            gmkit::install_host_random(|b| draw(b).ok_or(gmkit::Error::RandomUnavailable)).is_ok()
                && gmkit::sm9::install_host_random(|b| draw(b).ok_or(gmkit::sm9::Error::Randomness))
                    .is_ok()
        }) {
            return Err(super::RANDOM);
        }
        Ok(guard)
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        BUSY.set(false);
    }
}
