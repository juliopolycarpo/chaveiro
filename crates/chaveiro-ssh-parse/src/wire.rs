// SPDX-License-Identifier: MIT OR Apache-2.0

//! SSH wire primitives (RFC 4251 §5): a borrowing reader and an appending writer.

use core::fmt;

/// Why a buffer could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// What the decoder was reading, such as `"sign request key blob"`.
    pub field: &'static str,
    /// Byte offset in the buffer where the field starts.
    pub offset: usize,
    /// What was wrong at that offset.
    pub kind: ParseErrorKind,
}

/// The failure class of a [`ParseError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// The field needs more bytes than the buffer holds.
    Truncated {
        /// Bytes the field needs.
        needed: usize,
        /// Bytes left in the buffer.
        remaining: usize,
    },
    /// A string field is not valid UTF-8.
    InvalidUtf8,
    /// A fixed value differs from what the format requires.
    Unexpected {
        /// The value the format requires.
        expected: &'static str,
        /// The value found, rendered for the error message.
        received: String,
    },
    /// Bytes remain after the last field.
    TrailingBytes {
        /// Number of unread bytes.
        remaining: usize,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { field, offset, kind } = self;
        match kind {
            ParseErrorKind::Truncated { needed, remaining } => write!(
                f,
                "({field}): expected {needed} bytes at offset {offset} | received: {remaining} bytes remaining"
            ),
            ParseErrorKind::InvalidUtf8 => {
                write!(f, "({field}): expected UTF-8 at offset {offset} | received: invalid bytes")
            }
            ParseErrorKind::Unexpected { expected, received } => {
                write!(
                    f,
                    "({field}): expected {expected} at offset {offset} | received: {received}"
                )
            }
            ParseErrorKind::TrailingBytes { remaining } => write!(
                f,
                "({field}): expected end of data at offset {offset} | received: {remaining} trailing bytes"
            ),
        }
    }
}

impl core::error::Error for ParseError {}

/// Cursor over an SSH-encoded buffer. Every read borrows from the buffer; nothing is copied.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buffer: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    /// Starts reading at the first byte of `buffer`.
    #[must_use]
    pub const fn new(buffer: &'a [u8]) -> Self {
        Self { buffer, offset: 0 }
    }

    /// Bytes not read yet.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.buffer.len() - self.offset
    }

    /// True when every byte has been read.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Offset of the next unread byte.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Reads `length` raw bytes.
    pub fn bytes(&mut self, length: usize, field: &'static str) -> Result<&'a [u8], ParseError> {
        let remaining = self.remaining();
        let end = self.offset.checked_add(length).filter(|end| *end <= self.buffer.len());
        let Some(end) = end else {
            return Err(self.error(field, ParseErrorKind::Truncated { needed: length, remaining }));
        };
        let bytes = self.buffer.get(self.offset..end).unwrap_or_default();
        self.offset = end;
        Ok(bytes)
    }

    /// Reads one byte.
    pub fn u8(&mut self, field: &'static str) -> Result<u8, ParseError> {
        Ok(self.bytes(1, field)?.first().copied().unwrap_or_default())
    }

    /// Reads an SSH `boolean`: any non-zero byte is true.
    pub fn boolean(&mut self, field: &'static str) -> Result<bool, ParseError> {
        Ok(self.u8(field)? != 0)
    }

    /// Reads a big-endian `uint32`.
    pub fn u32(&mut self, field: &'static str) -> Result<u32, ParseError> {
        let bytes = self.bytes(4, field)?;
        let mut array = [0_u8; 4];
        array.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(array))
    }

    /// Reads an SSH `string`: a `uint32` length followed by that many bytes.
    pub fn string(&mut self, field: &'static str) -> Result<&'a [u8], ParseError> {
        let length = self.u32(field)? as usize;
        self.bytes(length, field)
    }

    /// Reads an SSH `string` that must hold UTF-8 text.
    pub fn utf8(&mut self, field: &'static str) -> Result<&'a str, ParseError> {
        let start = self.offset;
        let bytes = self.string(field)?;
        core::str::from_utf8(bytes).map_err(|_| ParseError {
            field,
            offset: start,
            kind: ParseErrorKind::InvalidUtf8,
        })
    }

    /// Returns every unread byte and moves to the end.
    pub fn rest(&mut self) -> &'a [u8] {
        let rest = self.buffer.get(self.offset..).unwrap_or_default();
        self.offset = self.buffer.len();
        rest
    }

    /// Fails when unread bytes remain, so a longer message is not mistaken for a shorter one.
    pub fn finish(&self, field: &'static str) -> Result<(), ParseError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(self.error(field, ParseErrorKind::TrailingBytes { remaining: self.remaining() }))
        }
    }

    /// Builds an error located at the current offset.
    #[must_use]
    pub const fn error(&self, field: &'static str, kind: ParseErrorKind) -> ParseError {
        ParseError { field, offset: self.offset, kind }
    }
}

/// Appends SSH-encoded values to a byte vector.
#[derive(Debug)]
pub struct Writer<'a> {
    output: &'a mut Vec<u8>,
}

impl<'a> Writer<'a> {
    /// Appends to `output`, keeping what it already holds.
    pub const fn new(output: &'a mut Vec<u8>) -> Self {
        Self { output }
    }

    /// Appends one byte.
    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.output.push(value);
        self
    }

    /// Appends an SSH `boolean`.
    pub fn boolean(&mut self, value: bool) -> &mut Self {
        self.u8(u8::from(value))
    }

    /// Appends a big-endian `uint32`.
    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.output.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Appends an SSH `string`. The format cannot carry more than `u32::MAX` bytes, so a
    /// longer value is cut to that length.
    pub fn string(&mut self, value: &[u8]) -> &mut Self {
        let length = u32::try_from(value.len()).unwrap_or(u32::MAX);
        self.u32(length);
        self.output.extend_from_slice(value.get(..length as usize).unwrap_or(value));
        self
    }

    /// Appends raw bytes with no length prefix.
    pub fn raw(&mut self, value: &[u8]) -> &mut Self {
        self.output.extend_from_slice(value);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_back_every_primitive_the_writer_emits() {
        let mut buffer = Vec::new();
        Writer::new(&mut buffer).u8(7).boolean(true).u32(0xDEAD_BEEF).string(b"abc").raw(b"zz");

        let mut reader = Reader::new(&buffer);
        assert_eq!(reader.u8("byte").unwrap(), 7);
        assert!(reader.boolean("flag").unwrap());
        assert_eq!(reader.u32("number").unwrap(), 0xDEAD_BEEF);
        assert_eq!(reader.utf8("text").unwrap(), "abc");
        assert_eq!(reader.rest(), b"zz");
        reader.finish("message").unwrap();
    }

    #[test]
    fn truncated_string_names_field_offset_and_sizes() {
        // Length says 16 bytes, only 2 follow.
        let buffer = [0, 0, 0, 16, b'h', b'i'];
        let error = Reader::new(&buffer).string("key blob").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(key blob): expected 16 bytes at offset 4 | received: 2 bytes remaining"
        );
    }

    #[test]
    fn length_near_usize_max_is_truncation_not_overflow() {
        let buffer = [0xFF, 0xFF, 0xFF, 0xFF, 1];
        let error = Reader::new(&buffer).string("blob").unwrap_err();
        assert_eq!(
            error.kind,
            ParseErrorKind::Truncated { needed: u32::MAX as usize, remaining: 1 }
        );
    }

    #[test]
    fn invalid_utf8_is_reported_at_the_string_start() {
        let buffer = [0, 0, 0, 2, 0xC3, 0x28];
        let error = Reader::new(&buffer).utf8("user name").unwrap_err();
        assert_eq!(
            error,
            ParseError { field: "user name", offset: 0, kind: ParseErrorKind::InvalidUtf8 }
        );
    }

    #[test]
    fn finish_rejects_trailing_bytes() {
        let buffer = [1, 2, 3];
        let mut reader = Reader::new(&buffer);
        reader.u8("first").unwrap();
        let error = reader.finish("message").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(message): expected end of data at offset 1 | received: 2 trailing bytes"
        );
    }
}
