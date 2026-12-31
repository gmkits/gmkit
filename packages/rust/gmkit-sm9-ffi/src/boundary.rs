//! Raw pointer handling shared by the exported C symbols.
//! The caller owns storage and guarantees all nonempty ranges are live for
//! the duration of the call. No borrowed input escapes the entry point.

macro_rules! c_entry {
    (fn $name:ident ($($arg:ident: $ty:ty),* $(,)?) -> $result:ty $body:block) => {
        #[allow(unsafe_code)]
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name($($arg: $ty),*) -> $result {
            crate::guard(|| $body)
        }
    };
}
pub(crate) use c_entry;

/// # Safety
/// A nonempty input refers to a live, readable allocation for the chosen
/// lifetime. The returned slice may only be used during this native invocation.
#[allow(unsafe_code)]
pub(crate) unsafe fn bytes<'a>(ptr: *const u8, len: i64) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || !(1..=i32::MAX as i64).contains(&len) {
        return None;
    }
    let size = len as usize;
    ptr.addr().checked_add(size)?;
    // SAFETY: The caller supplies readable storage, and size is in 1..=isize::MAX.
    Some(unsafe { std::slice::from_raw_parts(ptr, size) })
}

pub(crate) fn disjoint(a: usize, n: usize, b: usize, m: usize) -> bool {
    if n == 0 || m == 0 {
        return true;
    }
    match (a.checked_add(n), b.checked_add(m)) {
        (Some(end_a), Some(end_b)) => end_a <= b || end_b <= a,
        _ => false,
    }
}

pub(crate) fn valid_size<T>(len: *mut T, inputs: &[&[u8]]) -> bool {
    !len.is_null()
        && len.is_aligned()
        && inputs.iter().all(|bytes| {
            disjoint(
                len.addr(),
                size_of::<T>(),
                bytes.as_ptr().addr(),
                bytes.len(),
            )
        })
}

pub(crate) fn valid_buffer<T>(ptr: *mut u8, cap: i64, len: *mut T, inputs: &[&[u8]]) -> bool {
    let Ok(size) = usize::try_from(cap) else {
        return false;
    };
    !ptr.is_null()
        && size > 0
        && disjoint(ptr.addr(), size, len.addr(), size_of::<T>())
        && inputs
            .iter()
            .all(|bytes| disjoint(ptr.addr(), size, bytes.as_ptr().addr(), bytes.len()))
}

/// # Safety
/// Caller supplies disjoint writable output and length slots. Their alignment,
/// capacity and separation must be checked before performing any operation.
#[allow(unsafe_code)]
pub(crate) unsafe fn copy<T: TryFrom<usize>>(
    ptr: *mut u8,
    cap: i64,
    len: *mut T,
    data: &[u8],
) -> Option<i32> {
    if data.is_empty() || data.len() > usize::try_from(cap).ok()? {
        return None;
    }
    let count = T::try_from(data.len()).ok()?;
    // SAFETY: Output storage is valid by contract. The source is an independent,
    // owned result and is never an alias of a caller-supplied buffer.
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), ptr, data.len());
        len.write(count);
    }
    Some(1)
}
