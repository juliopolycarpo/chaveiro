// SPDX-License-Identifier: GPL-3.0-or-later

//! Base64 and hex as the wire formats use them.

use base64::Engine;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, PAD};
use zeroize::Zeroizing;

use super::CryptoError;

/// Standard alphabet. Decoding accepts padded and unpadded input and non-zero trailing
/// bits, as the reference reader does; encoding always pads.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

const STRICT_OUT: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, PAD);

/// Decodes standard base64. `what` names the field in the error.
pub(crate) fn b64_decode(what: &'static str, text: &str) -> Result<Vec<u8>, CryptoError> {
    LENIENT.decode(text.as_bytes()).map_err(|error| {
        CryptoError::malformed(
            what,
            "standard base64",
            format!("{} characters ({error})", text.len()),
        )
    })
}

/// Encodes standard base64 with padding.
pub(crate) fn b64_encode(bytes: &[u8]) -> String {
    STRICT_OUT.encode(bytes)
}

/// Encodes secret bytes as padded standard base64 into a zeroizing string sized exactly
/// up front, so no reallocation leaves an unwiped copy behind.
pub(crate) fn b64_encode_secret(bytes: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
    STRICT_OUT.encode_string(bytes, &mut text);
    text
}

/// Lowercase hex.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_padded_unpadded_and_loose_trailing_bits() {
        assert_eq!(b64_decode("t", "YWI=").unwrap(), b"ab");
        assert_eq!(b64_decode("t", "YWI").unwrap(), b"ab");
        // "YWJ" carries non-zero trailing bits; the reference accepts it.
        assert_eq!(b64_decode("t", "YWJ").unwrap(), b"ab");
        assert_eq!(b64_encode(b"ab"), "YWI=");
    }

    #[test]
    fn rejects_other_alphabets_and_names_the_field() {
        let error = b64_decode("EncString iv", "a-_b").unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("(EncString iv): expected standard base64 | received: 4 characters"),
            "{error}"
        );
    }

    #[test]
    fn secret_encoding_matches_the_plain_one_in_an_exact_buffer() {
        for length in 0..8 {
            let bytes = vec![0xa5; length];
            let secret = b64_encode_secret(&bytes);
            assert_eq!(secret.as_str(), b64_encode(&bytes));
            assert_eq!(secret.capacity(), secret.len(), "length {length}");
        }
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex_encode(&[0x00, 0xab, 0x7f]), "00ab7f");
    }
}
