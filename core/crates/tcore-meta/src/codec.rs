// SPDX-License-Identifier: Apache-2.0
//! The canonical binary encoding of operations, checkpoints and snapshots.
//!
//! - integers: unsigned, big-endian, fixed width (`u8`, `u16`, `u32`, `u64`);
//! - identifiers: 16 raw bytes; hashes: 32 raw bytes;
//! - strings: `u16` length ‖ UTF-8 bytes; byte strings: `u32` length ‖ bytes;
//! - optional values: `0x00` (absent) or `0x01` ‖ value;
//! - lists: `u32` count ‖ items.
//!
//! Every value has exactly one encoding and the decoder accepts nothing else: a tag other than
//! `0`/`1`, invalid UTF-8, a length beyond its limit or bytes left over are errors. Therefore
//! `encode(decode(b)) == b` for every accepted `b`, which the property tests check.

use std::fmt;

/// Why a byte string could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// The input ended inside a value.
    Truncated,
    /// Bytes follow the last value.
    TrailingBytes,
    /// A value is out of range or structurally wrong.
    Invalid(&'static str),
    /// The schema version is not one this build implements.
    UnsupportedSchema(u8),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("encoded value is truncated"),
            Self::TrailingBytes => f.write_str("bytes follow the encoded value"),
            Self::Invalid(what) => write!(f, "invalid encoded value: {what}"),
            Self::UnsupportedSchema(v) => write!(f, "unsupported schema version {v}"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Result of decoding.
pub type CodecResult<T> = Result<T, CodecError>;

/// Appends canonical encodings to a buffer.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The encoded bytes.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    /// One byte.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// A big-endian `u16`.
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// A big-endian `u32`.
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// A big-endian `u64`.
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Fixed-length raw bytes (identifiers, hashes).
    pub fn raw(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }

    /// `0x00` or `0x01`.
    pub fn bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    /// A string of at most `u16::MAX` bytes; longer input is cut at a character boundary
    /// (callers validate lengths before encoding, so this only guards against misuse).
    pub fn str(&mut self, v: &str) {
        let mut end = v.len().min(usize::from(u16::MAX));
        while !v.is_char_boundary(end) {
            end -= 1;
        }
        let len = u16::try_from(end).unwrap_or(u16::MAX);
        self.u16(len);
        self.buf.extend_from_slice(&v.as_bytes()[..end]);
    }

    /// A byte string (`u32` length).
    pub fn bytes(&mut self, v: &[u8]) {
        self.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
        self.buf.extend_from_slice(v);
    }

    /// A list count.
    pub fn count(&mut self, n: usize) {
        self.u32(u32::try_from(n).unwrap_or(u32::MAX));
    }
}

/// Reads canonical encodings from a byte slice.
#[derive(Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// Fails unless every byte was consumed.
    ///
    /// # Errors
    ///
    /// [`CodecError::TrailingBytes`].
    pub const fn finish(self) -> CodecResult<()> {
        if self.rest.is_empty() { Ok(()) } else { Err(CodecError::TrailingBytes) }
    }

    /// Bytes not read yet.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    fn take(&mut self, n: usize) -> CodecResult<&'a [u8]> {
        if self.rest.len() < n {
            return Err(CodecError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// One byte.
    ///
    /// # Errors
    ///
    /// [`CodecError::Truncated`].
    pub fn u8(&mut self) -> CodecResult<u8> {
        Ok(self.take(1)?[0])
    }

    /// A big-endian `u16`.
    ///
    /// # Errors
    ///
    /// [`CodecError::Truncated`].
    pub fn u16(&mut self) -> CodecResult<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// A big-endian `u32`.
    ///
    /// # Errors
    ///
    /// [`CodecError::Truncated`].
    pub fn u32(&mut self) -> CodecResult<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// A big-endian `u64`.
    ///
    /// # Errors
    ///
    /// [`CodecError::Truncated`].
    pub fn u64(&mut self) -> CodecResult<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// A fixed-size array.
    ///
    /// # Errors
    ///
    /// [`CodecError::Truncated`].
    pub fn array<const N: usize>(&mut self) -> CodecResult<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// `0x00` / `0x01`.
    ///
    /// # Errors
    ///
    /// [`CodecError::Invalid`] for any other byte.
    pub fn bool(&mut self) -> CodecResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CodecError::Invalid("boolean or option tag")),
        }
    }

    /// A string of at most `max` bytes.
    ///
    /// # Errors
    ///
    /// [`CodecError::Invalid`] if longer than `max` or not UTF-8.
    pub fn str(&mut self, max: usize) -> CodecResult<String> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(CodecError::Invalid("string too long"));
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| CodecError::Invalid("string is not UTF-8"))
    }

    /// A byte string of at most `max` bytes.
    ///
    /// # Errors
    ///
    /// [`CodecError::Invalid`] if longer than `max`.
    pub fn bytes(&mut self, max: usize) -> CodecResult<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(CodecError::Invalid("byte string too long"));
        }
        Ok(self.take(len)?.to_vec())
    }

    /// A list count of at most `max`.
    ///
    /// # Errors
    ///
    /// [`CodecError::Invalid`] if larger than `max`.
    pub fn count(&mut self, max: usize) -> CodecResult<usize> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(CodecError::Invalid("list too long"));
        }
        // Every item takes at least one byte: refuse counts the input cannot hold, so a forged
        // count never makes the decoder reserve memory.
        if n > self.rest.len() {
            return Err(CodecError::Truncated);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_strictness() {
        let mut w = Writer::new();
        w.u8(7);
        w.u16(0x1234);
        w.u32(5);
        w.u64(u64::MAX);
        w.bool(true);
        w.str("héllo");
        w.bytes(&[1, 2, 3]);
        let bytes = w.finish();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u16().unwrap(), 0x1234);
        assert_eq!(r.u32().unwrap(), 5);
        assert_eq!(r.u64().unwrap(), u64::MAX);
        assert!(r.bool().unwrap());
        assert_eq!(r.str(10).unwrap(), "héllo");
        assert_eq!(r.bytes(3).unwrap(), vec![1, 2, 3]);
        r.finish().unwrap();

        assert_eq!(Reader::new(&[2]).bool(), Err(CodecError::Invalid("boolean or option tag")));
        assert_eq!(
            Reader::new(&[0, 2, 0xff, 0xfe]).str(10),
            Err(CodecError::Invalid("string is not UTF-8"))
        );
        assert_eq!(Reader::new(&[0, 9, b'a']).str(5), Err(CodecError::Invalid("string too long")));
        assert_eq!(Reader::new(&[0, 0, 0, 200]).count(1000), Err(CodecError::Truncated));
        assert_eq!(Reader::new(&[1]).finish(), Err(CodecError::TrailingBytes));
    }
}
