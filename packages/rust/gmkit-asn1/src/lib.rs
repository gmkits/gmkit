//! Bounded single-octet-tag DER primitives for the GMKit wire profiles.
//!
//! Readers borrow their input. Use [validate] for recursive structural checks,
//! then enforce field types, DEFAULTs and IMPLICIT constraints in the schema.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

/// Maximum total size in bytes of one encoded value, including tag and length.
pub const MAX_SIZE: usize = 16 * 1024 * 1024 + 4096;
/// Maximum direct children per constructed value during [validate] and per [set].
pub const MAX_ITEMS: usize = 256;
const MAX_DEPTH: usize = 24;
const MAX_NODES: usize = 32768;

/// Encoding, framing and resource errors for the supported ASN.1 subset.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Error {
    /// Malformed, noncanonical or unsupported input, or an unexpected field.
    Invalid,
    /// A byte, item, depth, node or allocation limit was reached.
    Limit,
}
/// A decoded or encoded value, or the [Error] that prevented processing.
pub type Result<T> = std::result::Result<T, Error>;
use Error::{Invalid, Limit};

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Invalid => "invalid DER",
            Limit => "ASN.1 resource limit exceeded",
        })
    }
}
impl std::error::Error for Error {}

/// Borrowing cursor over consecutive tag-length-value (TLV) encodings.
/// Reads check the outer framing and may advance the cursor even on failure.
/// Use [validate] for recursive checks and discard the cursor after an error.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Start at the first byte. Validation occurs on subsequent reads.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
    /// Borrow all unread bytes without advancing.
    pub fn rest(&self) -> &'a [u8] {
        self.0
    }
    /// Return whether all bytes have been consumed.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Require exact consumption. Trailing bytes cause [Error::Invalid].
    pub fn finish(self) -> Result<()> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Invalid)
        }
    }
    /// Compare the next tag byte without consuming it. An empty cursor returns false.
    pub fn next_is(&self, tag: u8) -> bool {
        self.0.first() == Some(&tag)
    }
    fn advance(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(Invalid)?;
        self.0 = tail;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8> {
        let (&byte, tail) = self.0.split_first().ok_or(Invalid)?;
        self.0 = tail;
        Ok(byte)
    }
    fn length(&mut self) -> Result<usize> {
        match self.byte()? {
            n @ 0..=127 => Ok(usize::from(n)),
            n @ 0x81..=0x84 => {
                let bytes = self.advance(usize::from(n & 127))?;
                if bytes.first() == Some(&0) {
                    return Err(Invalid);
                }
                let len = bytes.iter().fold(0usize, |x, &b| (x << 8) | usize::from(b));
                if len < 128 {
                    return Err(Invalid);
                }
                Ok(len)
            }
            _ => Err(Invalid),
        }
    }
    /// Consume the expected single-byte tag and its length and borrow only the payload.
    pub fn take(&mut self, tag: u8) -> Result<&'a [u8]> {
        if self.0.len() > MAX_SIZE {
            return Err(Limit);
        }
        if self.byte()? != tag || tag == 0 || tag & 31 == 31 {
            return Err(Invalid);
        }
        let len = self.length()?;
        self.advance(len)
    }
    /// Consume a value with the expected tag and borrow its complete TLV encoding.
    pub fn full(&mut self, tag: u8) -> Result<&'a [u8]> {
        let bytes = self.0;
        self.take(tag)?;
        Ok(&bytes[..bytes.len() - self.0.len()])
    }
    /// Consume one complete TLV of any supported single-byte tag.
    pub fn any(&mut self) -> Result<&'a [u8]> {
        self.full(*self.0.first().ok_or(Invalid)?)
    }
    /// Consume a minimally encoded INTEGER in the inclusive range 0 through 255.
    pub fn byte_int(&mut self) -> Result<u8> {
        match self.take(2)? {
            [b @ 0..=127] | [0, b @ 128..=255] => Ok(*b),
            _ => Err(Invalid),
        }
    }
}

/// Concatenate the payload slices under one tag with a minimal definite length.
/// The tag must fit in one byte. The caller supplies valid field contents.
/// The complete encoding must fit within [MAX_SIZE].
pub fn tlv(tag: u8, parts: &[&[u8]]) -> Result<Vec<u8>> {
    if tag == 0 || tag & 31 == 31 {
        return Err(Invalid);
    }
    let len = parts
        .iter()
        .try_fold(0usize, |acc, b| acc.checked_add(b.len()))
        .ok_or(Limit)?;
    if len > MAX_SIZE {
        return Err(Limit);
    }
    let n = len as u32;
    let width = if n < 128 {
        0
    } else {
        (32 - n.leading_zeros()).div_ceil(8) as usize
    };
    let total = len + 2 + width;
    if total > MAX_SIZE {
        return Err(Limit);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(total).map_err(|_| Limit)?;
    out.push(tag);
    if width == 0 {
        out.push(n as u8)
    } else {
        out.push(0x80 | width as u8);
        out.extend_from_slice(&n.to_be_bytes()[4 - width..]);
    }
    for part in parts {
        out.extend_from_slice(part)
    }
    Ok(out)
}

/// Wrap pre-encoded fields in a SEQUENCE in caller-supplied order.
pub fn seq(parts: &[&[u8]]) -> Result<Vec<u8>> {
    tlv(0x30, parts)
}
/// Encode a SET OF in the bytewise order of its complete DER elements.
pub fn set(parts: &[&[u8]]) -> Result<Vec<u8>> {
    if parts.len() > MAX_ITEMS {
        return Err(Limit);
    }
    let mut sorted = parts.to_vec();
    sorted.sort_unstable();
    tlv(0x31, &sorted)
}
/// Encode raw bytes as a primitive OCTET STRING, including a possible empty value.
pub fn octets(value: &[u8]) -> Result<Vec<u8>> {
    tlv(4, &[value])
}
/// Encode a nonnegative INTEGER with a leading sign octet only when required.
pub fn integer(value: u8) -> Result<Vec<u8>> {
    if value < 128 {
        tlv(2, &[&[value]])
    } else {
        tlv(2, &[&[0, value]])
    }
}

/// Validate one complete value, including ordered SET OFs and nested boundaries.
/// The maximum nesting depth is 24 below the root and the node budget is 32768.
/// Each container may contain at most [MAX_ITEMS] direct children.
/// Unknown primitive context tags are opaque. Only the universal types used by
/// the supported message and credential profiles are accepted.
pub fn validate(input: &[u8]) -> Result<()> {
    let mut r = Reader::new(input);
    check(&mut r, 0, &mut 0)?;
    r.finish()
}
fn check<'a>(r: &mut Reader<'a>, depth: usize, count: &mut usize) -> Result<&'a [u8]> {
    *count += 1;
    if depth > MAX_DEPTH || *count > MAX_NODES {
        return Err(Limit);
    }
    let tag = *r.rest().first().ok_or(Invalid)?;
    let start = r.rest();
    let payload = r.take(tag)?;
    if tag & 0x20 != 0 {
        if !matches!(tag, 0x30 | 0x31 | 0xa0..=0xbe) {
            return Err(Invalid);
        }
        let mut inner = Reader::new(payload);
        let mut previous: &[u8] = &[];
        let mut items = 0;
        while !inner.is_empty() {
            items += 1;
            if items > MAX_ITEMS {
                return Err(Limit);
            }
            let child = check(&mut inner, depth + 1, count)?;
            if tag == 0x31 && child < previous {
                return Err(Invalid);
            }
            previous = child;
        }
    } else if !primitive(tag, payload) {
        return Err(Invalid);
    }
    Ok(&start[..start.len() - r.rest().len()])
}
fn primitive(tag: u8, v: &[u8]) -> bool {
    match tag {
        1 => matches!(v, [0] | [255]),
        2 | 10 => !matches!(v, [] | [0, 0..=127, ..] | [255, 128..=255, ..]),
        3 => match v {
            [0, ..] => true,
            [n @ 1..=7, .., last] => last & ((1u8 << n) - 1) == 0,
            _ => false,
        },
        4 | 0x80..=0x9e => true,
        5 => v.is_empty(),
        6 => {
            let mut first = true;
            for &b in v {
                if first && b == 0x80 {
                    return false;
                }
                first = b & 128 == 0;
            }
            !v.is_empty() && first
        }
        12 => std::str::from_utf8(v).is_ok(),
        18 => v.iter().all(|b| b.is_ascii_digit() || *b == b' '),
        19 => v
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(b)),
        20 => true,
        22 | 26 => v.is_ascii(),
        23 | 24 => valid_time(tag, v),
        28 => v.len().is_multiple_of(4),
        30 => v.len().is_multiple_of(2),
        _ => false,
    }
}

// Fixed whole-second UTC form used by the message and certificate profiles.
fn valid_time(tag: u8, v: &[u8]) -> bool {
    let year_len = if tag == 23 { 2 } else { 4 };
    let Some(digits) = v.strip_suffix(b"Z") else {
        return false;
    };
    if digits.len() != year_len + 10 || !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let num = |s: &[u8]| s.iter().fold(0u32, |n, b| n * 10 + u32::from(b - b'0'));
    let mut year = num(&digits[..year_len]);
    if year_len == 2 {
        year += if year < 50 { 2000 } else { 1900 };
    }
    let d = &digits[year_len..];
    let days = match num(&d[..2]) {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&num(&d[2..4]))
        && num(&d[4..6]) < 24
        && num(&d[6..8]) < 60
        && num(&d[8..]) < 60
}

/// Explicit legacy reader for data and digest containers. Only SEQUENCE and
/// `[0]` EXPLICIT may use indefinite lengths. Primitive values remain canonical.
/// The caller must separately check the message type and body schema.
/// Do not use normalization as part of a signature-verification pipeline.
pub fn normalize_data_ber(input: &[u8]) -> Result<Vec<u8>> {
    if input.len() > MAX_SIZE {
        return Err(Limit);
    }
    let mut reader = Reader::new(input);
    let output = ber_value(&mut reader, 0, &mut 0)?;
    reader.finish()?;
    validate(&output)?;
    Ok(output)
}
fn ber_value(r: &mut Reader<'_>, depth: usize, nodes: &mut usize) -> Result<Vec<u8>> {
    *nodes += 1;
    if depth > MAX_DEPTH || *nodes > MAX_NODES {
        return Err(Limit);
    }
    match r.rest().first().copied().ok_or(Invalid)? {
        2 | 4 | 5 | 6 => Ok(r.any()?.to_vec()),
        tag @ (0x30 | 0xa0) => {
            r.byte()?;
            let indefinite = r.next_is(0x80);
            let mut sub;
            let contents = if indefinite {
                r.byte()?;
                r
            } else {
                let len = r.length()?;
                sub = Reader::new(r.advance(len)?);
                &mut sub
            };
            let mut payload = Vec::new();
            for count in 0..=MAX_ITEMS {
                if indefinite && contents.rest().starts_with(&[0, 0]) {
                    contents.advance(2)?;
                    break;
                }
                if !indefinite && contents.is_empty() {
                    break;
                }
                if count == MAX_ITEMS {
                    return Err(Limit);
                }
                let child = ber_value(contents, depth + 1, nodes)?;
                if child.len() > MAX_SIZE - payload.len() {
                    return Err(Limit);
                }
                payload.extend_from_slice(&child);
            }
            tlv(tag, &[&payload])
        }
        _ => Err(Invalid),
    }
}
