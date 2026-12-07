// SPDX-License-Identifier: GPL-3.0-or-later

//! COSE_Encrypt0 (RFC 9052 section 5.2) as type 7 EncStrings and sealed blobs use it.

use super::CryptoError;
use super::cbor::{self, Value};

/// alg: XAES-256-GCM, private-use value.
pub(crate) const ALG_XAES_256_GCM: i128 = -70_010;
/// alg: XChaCha20-Poly1305, private-use value. Recognised only to name it in errors.
pub(crate) const ALG_XCHACHA20_POLY1305: i128 = -70_000;
/// alg: AES-256-CBC-HMAC-SHA256 AEAD, private-use value.
pub(crate) const ALG_AES256_CBC_HMAC_AEAD: i128 = -70_011;
/// alg: A256GCM (IANA).
pub(crate) const ALG_A256GCM: i128 = 3;

const LABEL_ALG: i128 = 1;
const LABEL_CONTENT_TYPE: i128 = 3;
const LABEL_KID: i128 = 4;
const LABEL_IV: i128 = 5;
/// Private-use header: which kind of safe object this is.
pub(crate) const LABEL_SAFE_NAMESPACE: i128 = -80_002;
/// Private-use header: what the safe object's content is.
pub(crate) const LABEL_CONTENT_NAMESPACE: i128 = -80_001;

const UTF8_PADDED: &str = "application/x.bitwarden.utf8-padded";
const SPKI_PUBLIC_KEY: &str = "application/x.bitwarden.spki-public-key";
const LEGACY_KEY: &str = "application/x.bitwarden.legacy-key";
const CBOR_PADDED: &str = "application/x.bitwarden.cbor-padded";

/// What a type 7 message holds, from protected header label 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentFormat {
    /// `application/x.bitwarden.utf8-padded`: text, padded to a multiple of 32 bytes.
    Utf8,
    /// 284: PKCS#8 private key DER.
    Pkcs8PrivateKey,
    /// `application/x.bitwarden.spki-public-key`: SPKI public key DER.
    SpkiPublicKeyDer,
    /// 101: COSE_Key.
    CoseKey,
    /// `application/x.bitwarden.legacy-key`: 32 or 64 raw key bytes.
    BitwardenLegacyKey,
    /// 42: opaque bytes.
    OctetStream,
    /// 60: CBOR.
    Cbor,
    /// `application/x.bitwarden.cbor-padded`: the content of a sealed blob envelope.
    CborPadded,
}

impl ContentFormat {
    fn parse(value: Option<&Value<'_>>) -> Result<Self, CryptoError> {
        const WHAT: &str = "COSE content type";
        match value {
            Some(Value::Text(UTF8_PADDED)) => Ok(Self::Utf8),
            Some(Value::Text(SPKI_PUBLIC_KEY)) => Ok(Self::SpkiPublicKeyDer),
            Some(Value::Text(LEGACY_KEY)) => Ok(Self::BitwardenLegacyKey),
            Some(Value::Text(CBOR_PADDED)) => Ok(Self::CborPadded),
            Some(Value::Int(284)) => Ok(Self::Pkcs8PrivateKey),
            Some(Value::Int(101)) => Ok(Self::CoseKey),
            Some(Value::Int(42)) => Ok(Self::OctetStream),
            Some(Value::Int(60)) => Ok(Self::Cbor),
            Some(Value::Text(other)) => Err(CryptoError::unsupported(
                WHAT,
                "a Bitwarden content format",
                format!("{other:?}"),
            )),
            Some(other) => {
                Err(CryptoError::unsupported(WHAT, "a Bitwarden content format", other.kind()))
            }
            None => Err(CryptoError::malformed(WHAT, "header label 3", "nothing")),
        }
    }

    fn write(self, out: &mut Vec<u8>) {
        match self {
            Self::Utf8 => cbor::write::text(out, UTF8_PADDED),
            Self::SpkiPublicKeyDer => cbor::write::text(out, SPKI_PUBLIC_KEY),
            Self::BitwardenLegacyKey => cbor::write::text(out, LEGACY_KEY),
            Self::CborPadded => cbor::write::text(out, CBOR_PADDED),
            Self::Pkcs8PrivateKey => cbor::write::int(out, 284),
            Self::CoseKey => cbor::write::int(out, 101),
            Self::OctetStream => cbor::write::int(out, 42),
            Self::Cbor => cbor::write::int(out, 60),
        }
    }
}

/// A parsed COSE_Encrypt0. Byte fields borrow from the input.
#[derive(Debug)]
pub(crate) struct Encrypt0<'a> {
    /// The protected header bstr contents exactly as received; the AAD covers these bytes.
    pub(crate) protected_raw: &'a [u8],
    pub(crate) alg: Option<i128>,
    pub(crate) content_format: Result<ContentFormat, CryptoError>,
    pub(crate) kid: Option<&'a [u8]>,
    pub(crate) safe_namespace: Option<i128>,
    pub(crate) content_namespace: Option<i128>,
    pub(crate) nonce: &'a [u8],
    pub(crate) ciphertext: &'a [u8],
}

impl<'a> Encrypt0<'a> {
    /// Parses an untagged COSE_Encrypt0.
    pub(crate) fn parse(what: &'static str, bytes: &'a [u8]) -> Result<Self, CryptoError> {
        let message = cbor::decode(what, bytes)?;
        let Value::Array(items) = &message else {
            return Err(CryptoError::malformed(
                what,
                "a COSE_Encrypt0 array of 3 items",
                message.kind(),
            ));
        };
        let [protected, unprotected, ciphertext] = items.as_slice() else {
            return Err(CryptoError::malformed(
                what,
                "a COSE_Encrypt0 array of 3 items",
                message.kind(),
            ));
        };
        let Value::Bytes(protected_raw) = protected else {
            return Err(CryptoError::malformed(
                what,
                "a protected header byte string",
                protected.kind(),
            ));
        };
        let Value::Bytes(ciphertext) = ciphertext else {
            return Err(CryptoError::malformed(
                what,
                "a ciphertext byte string",
                ciphertext.kind(),
            ));
        };

        // RFC 9052 section 3: a zero-length protected header stands for an empty map.
        let header = if protected_raw.is_empty() {
            Value::Map(Vec::new())
        } else {
            cbor::decode(what, protected_raw)?
        };
        let header = header.as_map(what)?;
        let int = |label| match Value::map_get_int(header, label) {
            None => Ok(None),
            Some(Value::Int(value)) => Ok(Some(*value)),
            Some(other) => {
                Err(CryptoError::malformed(what, "an integer header value", other.kind()))
            }
        };
        let alg = int(LABEL_ALG)?;
        let safe_namespace = int(LABEL_SAFE_NAMESPACE)?;
        let content_namespace = int(LABEL_CONTENT_NAMESPACE)?;
        let content_format = ContentFormat::parse(Value::map_get_int(header, LABEL_CONTENT_TYPE));
        let kid = match Value::map_get_int(header, LABEL_KID) {
            None => None,
            Some(Value::Bytes(kid)) => Some(*kid),
            Some(other) => {
                return Err(CryptoError::malformed(what, "a kid byte string", other.kind()));
            }
        };

        let unprotected = unprotected.as_map(what)?;
        let nonce = match Value::map_get_int(unprotected, LABEL_IV) {
            Some(Value::Bytes(nonce)) => *nonce,
            Some(other) => {
                return Err(CryptoError::malformed(what, "a nonce byte string", other.kind()));
            }
            None => {
                return Err(CryptoError::malformed(
                    what,
                    "a nonce in unprotected label 5",
                    "nothing",
                ));
            }
        };
        Ok(Self {
            protected_raw,
            alg,
            content_format,
            kid,
            safe_namespace,
            content_namespace,
            nonce,
            ciphertext,
        })
    }

    /// The AAD: CBOR of `["Encrypt0", protected, h'']`.
    pub(crate) fn aad(&self) -> Vec<u8> {
        enc_structure(self.protected_raw)
    }
}

/// CBOR of the RFC 9052 `Enc_structure` for COSE_Encrypt0 with empty external AAD.
pub(crate) fn enc_structure(protected_raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(protected_raw.len() + 16);
    cbor::write::array(&mut out, 3);
    cbor::write::text(&mut out, "Encrypt0");
    cbor::write::bytes(&mut out, protected_raw);
    cbor::write::bytes(&mut out, &[]);
    out
}

/// The protected header `{1: alg, 3: content type, 4: kid}`, in the order the reference
/// writer emits.
pub(crate) fn protected_header(alg: i64, content_format: ContentFormat, kid: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    cbor::write::map(&mut out, 3);
    cbor::write::int(&mut out, 1);
    cbor::write::int(&mut out, alg);
    cbor::write::int(&mut out, 3);
    content_format.write(&mut out);
    cbor::write::int(&mut out, 4);
    cbor::write::bytes(&mut out, kid);
    out
}

/// Serializes an untagged COSE_Encrypt0 with the nonce in the unprotected header.
pub(crate) fn encode_encrypt0(protected_raw: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(protected_raw.len() + nonce.len() + ciphertext.len() + 16);
    cbor::write::array(&mut out, 3);
    cbor::write::bytes(&mut out, protected_raw);
    cbor::write::map(&mut out, 1);
    cbor::write::int(&mut out, 5);
    cbor::write::bytes(&mut out, nonce);
    cbor::write::bytes(&mut out, ciphertext);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_formats_round_trip_through_the_header() {
        for format in [
            ContentFormat::Utf8,
            ContentFormat::Pkcs8PrivateKey,
            ContentFormat::SpkiPublicKeyDer,
            ContentFormat::CoseKey,
            ContentFormat::BitwardenLegacyKey,
            ContentFormat::OctetStream,
            ContentFormat::Cbor,
            ContentFormat::CborPadded,
        ] {
            let header = protected_header(-70_010, format, &[0; 16]);
            let message = encode_encrypt0(&header, &[1; 24], &[2; 20]);
            let parsed = Encrypt0::parse("t", &message).unwrap();
            assert_eq!(parsed.content_format, Ok(format));
            assert_eq!(parsed.alg, Some(-70_010));
            assert_eq!(parsed.kid, Some(&[0u8; 16][..]));
            assert_eq!(parsed.nonce, &[1; 24]);
            assert_eq!(parsed.ciphertext, &[2; 20]);
            assert_eq!(parsed.protected_raw, header.as_slice());
        }
    }

    #[test]
    fn content_types_16_and_18_and_a_missing_one_are_refused() {
        for (content_type, expected) in [
            (
                Some(Value::Int(16)),
                "(COSE content type): expected a Bitwarden content format | received: integer 16",
            ),
            (
                Some(Value::Int(18)),
                "(COSE content type): expected a Bitwarden content format | received: integer 18",
            ),
            (None, "(COSE content type): expected header label 3 | received: nothing"),
        ] {
            assert_eq!(
                ContentFormat::parse(content_type.as_ref()).unwrap_err().to_string(),
                expected
            );
        }
    }

    #[test]
    fn enc_structure_matches_the_layout() {
        let aad = enc_structure(&[0xa1, 0x01, 0x03]);
        assert_eq!(
            aad,
            [
                0x83, 0x68, b'E', b'n', b'c', b'r', b'y', b'p', b't', b'0', 0x43, 0xa1, 0x01, 0x03,
                0x40
            ]
        );
    }

    #[test]
    fn malformed_messages_are_errors() {
        let header = protected_header(-70_010, ContentFormat::Utf8, &[0; 16]);
        let good = encode_encrypt0(&header, &[1; 24], &[2; 20]);
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                vec![0x82, 0x40, 0xa0],
                "(t): expected a COSE_Encrypt0 array of 3 items | received: array of 2 items",
            ),
            (
                vec![0x83, 0x41, 0x80, 0xa0, 0x40],
                "(t): expected a CBOR map | received: array of 0 items",
            ),
            (
                vec![0x83, 0x40, 0xa0, 0x40],
                "(t): expected a nonce in unprotected label 5 | received: nothing",
            ),
            (vec![0x83, 0x40, 0x80, 0x40], "(t): expected a CBOR map | received: array of 0 items"),
            (
                vec![0x83, 0x41, 0xa0, 0xa1, 0x05, 0x00, 0x40],
                "(t): expected a nonce byte string | received: integer 0",
            ),
            (
                vec![0x83, 0x60, 0xa0, 0x40],
                "(t): expected a protected header byte string | received: text string of 0 bytes",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(Encrypt0::parse("t", &input).unwrap_err().to_string(), expected);
        }
        for end in 0..good.len() {
            let _ = Encrypt0::parse("t", &good[..end]);
        }
    }
}
