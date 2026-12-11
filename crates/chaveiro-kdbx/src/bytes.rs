// SPDX-License-Identifier: GPL-3.0-or-later

//! A bounds-checked cursor over a byte slice. Every read names what it was reading, so a
//! truncated file reports the field that ran out.

use crate::error::KdbxError;

/// Reads little-endian integers and slices from the front of a byte slice.
pub(crate) struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Bytes not read yet.
    pub(crate) fn remaining(&self) -> usize {
        self.data.len()
    }

    /// The unread bytes, without consuming them.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.data
    }

    /// Consumes exactly `count` bytes.
    pub(crate) fn take(&mut self, count: usize, what: &'static str) -> Result<&'a [u8], KdbxError> {
        match self.data.split_at_checked(count) {
            Some((taken, rest)) => {
                self.data = rest;
                Ok(taken)
            }
            None => Err(KdbxError::corrupt(
                what,
                format!("{count} more bytes"),
                format!("{} bytes left", self.data.len()),
            )),
        }
    }

    pub(crate) fn array<const N: usize>(
        &mut self,
        what: &'static str,
    ) -> Result<[u8; N], KdbxError> {
        let bytes = self.take(N, what)?;
        <[u8; N]>::try_from(bytes).map_err(|_| {
            KdbxError::corrupt(what, format!("{N} bytes"), format!("{} bytes", bytes.len()))
        })
    }

    pub(crate) fn u8(&mut self, what: &'static str) -> Result<u8, KdbxError> {
        let [byte] = self.array::<1>(what)?;
        Ok(byte)
    }

    pub(crate) fn u16(&mut self, what: &'static str) -> Result<u16, KdbxError> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    pub(crate) fn u32(&mut self, what: &'static str) -> Result<u32, KdbxError> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian_integers_in_order() {
        let mut cursor = Cursor::new(&[1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(cursor.u8("a").unwrap(), 1);
        assert_eq!(cursor.u16("b").unwrap(), 0x0302);
        assert_eq!(cursor.u32("c").unwrap(), 0x0706_0504);
        assert_eq!(cursor.remaining(), 0);
    }

    #[test]
    fn a_short_read_names_the_field_and_the_shortfall() {
        let mut cursor = Cursor::new(&[1, 2]);
        let error = cursor.u32("header field length").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(header field length): expected 4 more bytes | received: 2 bytes left"
        );
        assert_eq!(cursor.remaining(), 2, "a failed read consumes nothing");
    }

    #[test]
    fn take_and_rest_agree() {
        let mut cursor = Cursor::new(b"abcdef");
        assert_eq!(cursor.take(2, "x").unwrap(), b"ab");
        assert_eq!(cursor.rest(), b"cdef");
        assert_eq!(cursor.array::<3>("y").unwrap(), *b"cde");
    }
}
