// SPDX-License-Identifier: Apache-2.0
//! A small little-endian binary writer and a bounds-checked reader. Every length is checked
//! against the remaining input and an explicit limit, so a hostile or damaged bundle fails with
//! [`Error::Malformed`] and never allocates more than it holds.

use crate::Error;

/// Appends little-endian fields.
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
    /// One byte.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    /// Two bytes.
    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    /// Four bytes.
    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    /// Eight bytes.
    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    /// Eight bytes, signed.
    pub fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    /// Four bytes, signed.
    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    /// An `f32` as its bits.
    pub fn f32(&mut self, v: f32) {
        self.u32(v.to_bits());
    }
    /// Raw bytes, no length.
    pub fn raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }
    /// Unsigned LEB128.
    pub fn var(&mut self, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(byte);
                return;
            }
            self.buf.push(byte | 0x80);
        }
    }
    /// Length-prefixed bytes (LEB128 length).
    pub fn bytes(&mut self, b: &[u8]) {
        self.var(b.len() as u64);
        self.raw(b);
    }
    /// Length-prefixed UTF-8.
    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    /// The bytes written.
    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
    /// Bytes written so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    /// Nothing written yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

/// Reads what [`Writer`] wrote.
#[derive(Debug)]
pub struct Reader<'a> {
    b: &'a [u8],
}

fn bad(what: &str) -> Error {
    Error::Malformed(what.to_string())
}

impl<'a> Reader<'a> {
    /// Reads `b` from the start.
    #[must_use]
    pub fn new(b: &'a [u8]) -> Self {
        Self { b }
    }
    /// Bytes left.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.b.len()
    }
    /// The next `n` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when fewer are left.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.b.len() {
            return Err(bad("truncated"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    /// A fixed-size array.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }
    /// One byte.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated.
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    /// Two bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated.
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    /// Four bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated.
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    /// Four bytes, signed.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated.
    pub fn i32(&mut self) -> Result<i32, Error> {
        Ok(i32::from_le_bytes(self.array()?))
    }
    /// Eight bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated.
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    /// Eight bytes, signed.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated.
    pub fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_le_bytes(self.array()?))
    }
    /// An `f32` from its bits; non-finite values are rejected.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated or not finite.
    pub fn f32(&mut self) -> Result<f32, Error> {
        let v = f32::from_bits(self.u32()?);
        if v.is_finite() { Ok(v) } else { Err(bad("non-finite number")) }
    }
    /// Unsigned LEB128 (at most 10 bytes).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] when truncated or too long.
    pub fn var(&mut self) -> Result<u64, Error> {
        let mut v = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = self.u8()?;
            if shift == 63 && byte > 1 {
                return Err(bad("varint overflow"));
            }
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(bad("varint too long"))
    }
    /// A length (LEB128) no larger than `max`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] over the limit or over what is left.
    pub fn len(&mut self, max: usize) -> Result<usize, Error> {
        let n = usize::try_from(self.var()?).map_err(|_| bad("length"))?;
        if n > max {
            return Err(bad("length over limit"));
        }
        Ok(n)
    }
    /// Length-prefixed bytes, at most `max`.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let n = self.len(max)?;
        self.take(n)
    }
    /// Length-prefixed UTF-8, at most `max` bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] (also for invalid UTF-8).
    pub fn str(&mut self, max: usize) -> Result<String, Error> {
        let b = self.bytes(max)?;
        String::from_utf8(b.to_vec()).map_err(|_| bad("utf-8"))
    }
    /// Fails unless everything was read.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for trailing bytes.
    pub fn finish(&self) -> Result<(), Error> {
        if self.b.is_empty() { Ok(()) } else { Err(bad("trailing bytes")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip_and_reject_overflow() {
        for v in [0u64, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            let mut w = Writer::new();
            w.var(v);
            let b = w.finish();
            let mut r = Reader::new(&b);
            assert_eq!(r.var().unwrap(), v);
            r.finish().unwrap();
        }
        let mut r = Reader::new(&[0xff; 11]);
        assert!(r.var().is_err());
    }

    #[test]
    fn lengths_are_bounded() {
        let mut w = Writer::new();
        w.var(1 << 40);
        let b = w.finish();
        assert!(Reader::new(&b).bytes(1000).is_err());
    }
}
