//! Adapter contract for opaque SM1 / SM7 device keys.
//! An integrator must supply a device and its SDK. There is no software fallback.
//! This is a single block primitive. Framing, mode and authentication belong
//! to the enclosing protocol. Key material never crosses this interface.
use std::num::NonZeroUsize;
use zeroize::Zeroizing;

/// Hardware-only symmetric block cipher family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// SM1 128-bit hardware block cipher.
    Sm1,
    /// SM7 64-bit hardware block cipher.
    Sm7,
}

/// Block-cipher operation direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Encrypt one plaintext block into ciphertext.
    Encrypt,
    /// Decrypt one ciphertext block into plaintext.
    Decrypt,
}

/// Failure returned when driving a [`DeviceKey`].
#[derive(Debug, PartialEq, Eq)]
pub enum DeviceError<E> {
    /// Supplied key handle is bound to a different [`Algorithm`].
    WrongAlgorithm,
    /// Input length does not match the device's exact single-block size.
    InvalidBlockSize,
    /// Vendor SDK or hardware device returned an error or short write.
    Provider(E),
}

/// Implement for a session-bound, non-exportable vendor key handle.
/// The device reports the exact block size and number of bytes processed.
/// A short write is an error. Do not retain the borrowed buffers.
pub trait DeviceKey {
    /// Vendor SDK error type surfaced through [`DeviceError::Provider`].
    type Error;
    /// Algorithm implemented by this hardware key handle.
    fn algorithm(&self) -> Algorithm;
    /// Exact single-block byte size required by this key handle.
    fn block_size(&self) -> NonZeroUsize;
    /// Transform a single block in the requested [`Direction`], returning bytes written.
    fn process_block(
        &mut self,
        direction: Direction,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Self::Error>;
}

/// Reject the wrong key type or a partial block before entering the SDK.
/// On a device error or short write the partial result is wiped on drop.
pub fn crypt_block<K: DeviceKey + ?Sized>(
    key: &mut K,
    algorithm: Algorithm,
    direction: Direction,
    input: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DeviceError<K::Error>> {
    if key.algorithm() != algorithm {
        return Err(DeviceError::WrongAlgorithm);
    }
    if key.block_size().get() != input.len() {
        return Err(DeviceError::InvalidBlockSize);
    }
    let mut output = Zeroizing::new(vec![0; input.len()]);
    let written = key
        .process_block(direction, input, &mut output)
        .map_err(DeviceError::Provider)?;
    if written != input.len() {
        return Err(DeviceError::InvalidBlockSize);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Probe {
        calls: Vec<Direction>,
        result: Result<usize, i32>,
    }

    impl DeviceKey for Probe {
        type Error = i32;
        fn algorithm(&self) -> Algorithm {
            Algorithm::Sm1
        }
        fn block_size(&self) -> NonZeroUsize {
            NonZeroUsize::new(16).unwrap()
        }
        fn process_block(
            &mut self,
            direction: Direction,
            _: &[u8],
            output: &mut [u8],
        ) -> Result<usize, i32> {
            self.calls.push(direction);
            output.fill(0xa5);
            self.result
        }
    }

    #[test]
    fn validate_before_dispatch_and_propagate_vendor_errors() {
        use Algorithm::*;
        use Direction::*;
        let mut key = Probe {
            calls: vec![],
            result: Err(7),
        };
        let block = [0; 16];
        assert_eq!(
            crypt_block(&mut key, Sm7, Encrypt, &block),
            Err(DeviceError::WrongAlgorithm)
        );
        assert_eq!(
            crypt_block(&mut key, Sm1, Encrypt, &[]),
            Err(DeviceError::InvalidBlockSize)
        );
        assert!(key.calls.is_empty());
        assert_eq!(
            crypt_block(&mut key, Sm1, Decrypt, &block),
            Err(DeviceError::Provider(7))
        );
        key.result = Ok(15);
        assert_eq!(
            crypt_block(&mut key, Sm1, Encrypt, &block),
            Err(DeviceError::InvalidBlockSize)
        );
        key.result = Ok(16);
        assert_eq!(
            *crypt_block(&mut key, Sm1, Encrypt, &block).unwrap(),
            [0xa5; 16]
        );
        assert_eq!(key.calls, [Decrypt, Encrypt, Encrypt]);
    }
}
