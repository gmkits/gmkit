//! Strict definite-length DER for the small subset used in SM9.
//! Read borrowed fields. Nothing is allocated based on an unvalidated length.
use crate::{Error, Result};

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        let (&b, rest) = self.0.split_first().ok_or(Error::InvalidInput)?;
        self.0 = rest;
        Ok(b)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let (data, rest) = self.0.split_at_checked(len).ok_or(Error::InvalidInput)?;
        self.0 = rest;
        Ok(data)
    }

    pub(crate) fn next_is(&self, tag: u8) -> bool {
        self.0.first() == Some(&tag)
    }
    pub(crate) fn take(&mut self, tag: u8) -> Result<&'a [u8]> {
        if self.byte()? != tag {
            return Err(Error::InvalidInput);
        }
        let len = match self.byte()? {
            n @ 0..=127 => usize::from(n),
            n @ 0x81..=0x84 => {
                let octets = self.bytes(usize::from(n & 0x7f))?;
                if octets.first() == Some(&0) {
                    return Err(Error::InvalidInput);
                }
                let value = octets
                    .iter()
                    .fold(0usize, |n, b| (n << 8) | usize::from(*b));
                if value < 128 {
                    return Err(Error::InvalidInput);
                }
                value
            }
            _ => return Err(Error::InvalidInput),
        };
        self.bytes(len)
    }

    pub(crate) fn bits(&mut self) -> Result<&'a [u8]> {
        self.take(3)?.strip_prefix(&[0]).ok_or(Error::InvalidInput)
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidInput)
        }
    }
}

pub(crate) fn tlv(tag: u8, parts: &[&[u8]]) -> Result<Vec<u8>> {
    let len = parts
        .iter()
        .try_fold(0usize, |n, p| n.checked_add(p.len()))
        .ok_or(Error::InvalidInput)?;
    let n = u32::try_from(len).map_err(|_| Error::InvalidInput)?;
    let cap = len.checked_add(6).ok_or(Error::InvalidInput)?;
    let mut out = Vec::new();
    out.try_reserve_exact(cap)
        .map_err(|_| Error::InvalidInput)?;
    out.push(tag);
    if n < 128 {
        out.push(n as u8);
    } else {
        let width = (32 - n.leading_zeros()).div_ceil(8);
        out.push(0x80 | width as u8);
        out.extend(n.to_be_bytes().into_iter().skip_while(|b| *b == 0));
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

pub(crate) fn bits(value: &[u8]) -> Result<Vec<u8>> {
    tlv(3, &[&[0], value])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_lengths() -> Result<()> {
        for (len, head) in [
            (127, &[4, 127][..]),
            (128, &[4, 129, 128]),
            (255, &[4, 129, 255]),
            (256, &[4, 130, 1, 0]),
            (65535, &[4, 130, 255, 255]),
            (65536, &[4, 131, 1, 0, 0]),
            (16_777_215, &[4, 131, 255, 255, 255]),
            (16_777_216, &[4, 132, 1, 0, 0, 0]),
        ] {
            let data = vec![0; len];
            let der = tlv(4, &[&data])?;
            assert!(der.starts_with(head));
            let mut reader = Reader::new(&der);
            assert_eq!(reader.take(4)?, data);
            reader.finish()?;
            println!("SM9CASE der-inner-{len} pass");
        }
        for malformed in [
            &[4, 0x80][..],
            &[4, 0x81, 1, 0],
            &[4, 0x82, 0, 128],
            &[4, 0x85, 1, 0, 0, 0, 0],
            &[4, 0x84, 255, 255, 255, 255],
            &[4, 2, 3],
        ] {
            assert!(Reader::new(malformed).take(4).is_err());
        }
        Ok(())
    }
}
