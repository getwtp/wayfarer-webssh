//! SSH data types, read and written the way RFC 4251 defines them.
//!
//! Every number on the wire is big-endian, every blob is a `u32` length followed
//! by its bytes, and `mpint` is the same blob with a redundant leading zero when
//! the top bit of the first byte is set. Names are comma-separated lists.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Underflow,
    BadMpint,
    Utf8,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Underflow => write!(f, "message ended before its fields"),
            WireError::BadMpint => write!(f, "malformed mpint"),
            WireError::Utf8 => write!(f, "expected UTF-8"),
        }
    }
}

impl std::error::Error for WireError {}

impl From<WireError> for String {
    fn from(e: WireError) -> String {
        e.to_string()
    }
}

/// Whether `len` bytes at `offset` are inside a buffer of `have` bytes.
///
/// The offset is checked first and the length compared against what is left, so
/// a sum whose terms a peer chose is never formed: on a 32-bit target it wraps,
/// and a wrapped sum passes a bound check it should fail. This is the same shape
/// as `frame::fits` in getwtp/translator, which closed the identical class
/// there.
pub fn fits(have: usize, offset: usize, len: usize) -> bool {
    offset <= have && len <= have - offset
}

/// `len` bytes at `offset`, advancing `offset` past them, or `None` when the
/// buffer cannot hold that many.
pub fn take<'a>(buf: &'a [u8], offset: &mut usize, len: usize) -> Option<&'a [u8]> {
    if !fits(buf.len(), *offset, len) {
        return None;
    }
    let start = *offset;
    let end = start + len;
    *offset = end;
    Some(&buf[start..end])
}

/// A cursor over one SSH message payload.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        take(self.buf, &mut self.pos, n).ok_or(WireError::Underflow)
    }

    /// Fixed-width bytes with no length prefix, for fields the RFC sizes.
    pub fn raw(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        self.take(n)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn bool(&mut self) -> Result<bool, WireError> {
        Ok(self.u8()? != 0)
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A length-prefixed blob.
    pub fn string(&mut self) -> Result<&'a [u8], WireError> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    /// A length-prefixed blob read as text.
    pub fn text(&mut self) -> Result<String, WireError> {
        let bytes = self.string()?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|_| WireError::Utf8)
    }

    /// A name-list, split into its members.
    pub fn names(&mut self) -> Result<Vec<String>, WireError> {
        let text = self.text()?;
        Ok(text
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// An `mpint`, returned as big-endian magnitude with leading zeros trimmed.
    pub fn mpint(&mut self) -> Result<Vec<u8>, WireError> {
        let bytes = self.string()?;
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        if bytes[0] & 0x80 != 0 {
            return Err(WireError::BadMpint);
        }
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        Ok(bytes[start..].to_vec())
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }
}

/// An append-only SSH message builder.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer::default()
    }

    pub fn with_type(t: u8) -> Self {
        let mut w = Writer::new();
        w.u8(t);
        w
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(u8::from(v))
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn string(&mut self, bytes: &[u8]) -> &mut Self {
        self.u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn text(&mut self, text: &str) -> &mut Self {
        self.string(text.as_bytes())
    }

    pub fn names(&mut self, names: &[&str]) -> &mut Self {
        self.text(&names.join(","))
    }

    /// An `mpint`: big-endian with a leading zero when the high bit is set.
    pub fn mpint(&mut self, bytes: &[u8]) -> &mut Self {
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let magnitude = &bytes[start..];
        match magnitude.first() {
            None => {
                self.u32(0);
            }
            Some(&first) if first & 0x80 != 0 => {
                self.u32(magnitude.len() as u32 + 1);
                self.buf.push(0);
                self.buf.extend_from_slice(magnitude);
            }
            Some(_) => {
                self.u32(magnitude.len() as u32);
                self.buf.extend_from_slice(magnitude);
            }
        }
        self
    }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// The `mpint` encoding of a big-endian shared secret, for the exchange hash.
pub fn mpint_bytes(magnitude: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.mpint(magnitude);
    w.into_bytes()
}

/// A length-prefixed blob, for hashing fields exactly as they appear on the wire.
pub fn string_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.string(bytes);
    w.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mpint_is_minimal_and_prefixed() {
        assert_eq!(
            mpint_bytes(&[0x00, 0x9a, 0x0f]),
            vec![0, 0, 0, 3, 0, 0x9a, 0x0f]
        );
        assert_eq!(mpint_bytes(&[0x7f]), vec![0, 0, 0, 1, 0x7f]);
        assert_eq!(mpint_bytes(&[0, 0, 0]), vec![0, 0, 0, 0]);
    }

    #[test]
    fn names_split_and_skip_empties() {
        let mut w = Writer::new();
        w.names(&["a", "b"]);
        let buf = w.into_bytes();
        let mut r = Reader::new(&buf);
        assert_eq!(r.names().unwrap(), vec!["a".to_string(), "b".to_string()]);
        assert!(r.is_empty());
    }

    #[test]
    fn reader_refuses_truncation() {
        let mut r = Reader::new(&[0, 0, 0, 4, 1, 2]);
        assert_eq!(r.string().unwrap_err(), WireError::Underflow);
    }

    #[test]
    fn a_length_past_the_end_is_not_a_slice() {
        let mut pos = 3;
        assert!(take(b"abcd", &mut pos, 1).is_some());
        assert!(take(b"abcd", &mut pos, usize::MAX).is_none());
        assert_eq!(pos, 4, "a refused take does not move the cursor");
        assert!(!fits(4, 5, 0));
        assert!(!fits(0, 0, 4));
    }

    #[test]
    fn mpint_rejects_a_negative_magnitude() {
        let mut r = Reader::new(&[0, 0, 0, 1, 0x80]);
        assert_eq!(r.mpint().unwrap_err(), WireError::BadMpint);
    }
}
