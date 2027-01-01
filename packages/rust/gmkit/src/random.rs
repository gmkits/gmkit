//! The native bridge always uses the OS. Bare WebAssembly has no OS CSPRNG.
use crate::{Error, Result};

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
pub(crate) fn fill_random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|_| Error::RandomUnavailable)
}

#[cfg(any(test, all(target_family = "wasm", target_os = "unknown")))]
mod host {
    use super::*;
    use std::sync::OnceLock;
    use zeroize::Zeroize;

    pub(super) type Fill = fn(&mut [u8]) -> Result<usize>;

    pub(super) struct Source(OnceLock<Fill>);

    impl Source {
        pub(super) const fn new() -> Self {
            Self(OnceLock::new())
        }

        pub(super) fn install(&self, source: Fill) -> Result<()> {
            self.0.set(source).map_err(|_| Error::InvalidState)
        }

        pub(super) fn fill(&self, bytes: &mut [u8]) -> Result<()> {
            let written = self.0.get().and_then(|source| source(bytes).ok());
            if written != Some(bytes.len()) {
                bytes.zeroize();
                return Err(Error::RandomUnavailable);
            }
            Ok(())
        }
    }
}

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
static SOURCE: host::Source = host::Source::new();

/// Install the bare Wasm host's cryptographically secure random byte provider once.
/// Return the number of bytes actually written. Missing, short or failed reads
/// abort the operation. Never substitute a non-cryptographic generator.
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub fn install_host_random(source: fn(&mut [u8]) -> Result<usize>) -> Result<()> {
    SOURCE.install(source)
}

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub(crate) fn fill_random(bytes: &mut [u8]) -> Result<()> {
    SOURCE.fill(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_entropy_requires_one_provider_and_a_complete_read() -> Result<()> {
        let source = host::Source::new();
        let mut bytes = [0xa5; 32];
        assert_eq!(source.fill(&mut bytes), Err(Error::RandomUnavailable));
        assert_eq!(bytes, [0; 32]);
        source.install(|buf| {
            buf.fill(0x5a);
            Ok(buf.len())
        })?;
        assert_eq!(source.install(|_| Ok(0)), Err(Error::InvalidState));
        source.fill(&mut bytes)?;
        assert_eq!(bytes, [0x5a; 32]);
        let failures: [host::Fill; 4] = [
            |_| Ok(0),
            |buf| {
                buf.fill(1);
                Ok(31)
            },
            |_| Ok(33),
            |_| Err(Error::InvalidInput),
        ];
        for failure in failures {
            let bad = host::Source::new();
            bad.install(failure)?;
            assert_eq!(bad.fill(&mut bytes), Err(Error::RandomUnavailable));
            assert_eq!(bytes, [0; 32]);
        }
        Ok(())
    }
}
