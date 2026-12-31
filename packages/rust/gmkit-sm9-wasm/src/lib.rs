//! Bare wasm32 adapter for public SM9 KEM ciphertexts (not secret key packages).
#![cfg(any(test, all(target_arch = "wasm32", target_os = "unknown")))]
#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]

use std::cell::Cell;

// A DER BIT STRING containing an uncompressed G1 point needs 3 + 65 bytes.
const CAPACITY: usize = 68;

thread_local! {
    static BUFFER: Cell<[u8; CAPACITY]> = const { Cell::new([0; CAPACITY]) };
}

/// The host writes a public input here and copies the result out before reuse.
/// No user-supplied address or allocator handle ever crosses into Rust.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn gmkit_sm9_wasm_buffer() -> *mut u8 {
    BUFFER.with(|slot| slot.as_ptr().cast())
}

/// Size in bytes of the single input/output buffer for this instance.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn gmkit_sm9_wasm_capacity() -> usize {
    CAPACITY
}

fn convert(len: usize, codec: fn(&[u8]) -> gmkit_sm9::Result<Vec<u8>>) -> usize {
    // Clear before parsing. Errors never expose previous output or stale bytes.
    let input = BUFFER.replace([0; CAPACITY]);
    let Some(output) = input.get(..len).and_then(|data| codec(data).ok()) else {
        return 0;
    };
    let mut next = [0; CAPACITY];
    let Some(dest) = next.get_mut(..output.len()) else {
        return 0;
    };
    dest.copy_from_slice(&output);
    BUFFER.set(next);
    output.len()
}

/// Encode a raw 33 or 65 byte KEM point. Return the DER length, or zero on error.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn gmkit_sm9_wasm_kem_to_der(len: usize) -> usize {
    convert(len, gmkit_sm9::kem_to_der)
}

/// Decode a DER BIT STRING. Return the raw point length, or zero on error.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn gmkit_sm9_wasm_kem_from_der(len: usize) -> usize {
    convert(len, gmkit_sm9::kem_from_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_length_is_checked_and_tail_is_cleared() {
        BUFFER.set([0xaa; CAPACITY]);
        assert_eq!(convert(2, |bytes| Ok(bytes.to_vec())), 2);
        let mut expected = [0; CAPACITY];
        expected[..2].fill(0xaa);
        assert_eq!(BUFFER.get(), expected);
        assert_eq!(convert(2, |_| Ok(vec![1; CAPACITY + 1])), 0);
        assert_eq!(BUFFER.get(), [0; CAPACITY]);
    }

    #[test]
    fn invalid_input_clears_buffer() {
        for len in [0, 33, 36, 65, 68, 69, usize::MAX] {
            for codec in [gmkit_sm9_wasm_kem_to_der, gmkit_sm9_wasm_kem_from_der] {
                BUFFER.set([0xff; CAPACITY]);
                assert_eq!(codec(len), 0);
                assert_eq!(BUFFER.get(), [0; CAPACITY]);
            }
        }
    }
}
