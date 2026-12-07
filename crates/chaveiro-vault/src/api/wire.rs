// SPDX-License-Identifier: GPL-3.0-or-later

//! Body encodings: form fields, JSON with secrets, and key-casing normalization.

use serde::Serialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::ApiError;

/// `application/x-www-form-urlencoded` of `fields`, percent-encoding everything but the
/// RFC 3986 unreserved characters. The buffer is sized for the worst case up front, so the
/// password hash it may hold is never left behind by a reallocation.
pub(crate) fn form_body(fields: &[(&str, &str)]) -> Zeroizing<Vec<u8>> {
    let capacity = fields.iter().map(|(name, value)| 3 * (name.len() + value.len()) + 2).sum();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    for (index, (name, value)) in fields.iter().enumerate() {
        if index > 0 {
            out.push(b'&');
        }
        percent_encode(name, &mut out);
        out.push(b'=');
        percent_encode(value, &mut out);
    }
    out
}

fn percent_encode(text: &str, out: &mut Vec<u8>) {
    let hex_digit = |nibble: u8| if nibble < 10 { b'0' + nibble } else { b'A' + nibble - 10 };
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte);
        } else {
            out.extend_from_slice(&[b'%', hex_digit(byte >> 4), hex_digit(byte & 0x0f)]);
        }
    }
}

/// JSON of `value` in a zeroizing buffer of `capacity` bytes. Size it above the output:
/// serde grows the buffer otherwise, and growth leaves an unwiped copy.
pub(crate) fn json_body(value: &impl Serialize, capacity: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    // Serializing plain structs of strings into a Vec cannot fail.
    let _ = serde_json::to_writer(&mut *out, value);
    out
}

/// Parses a JSON body and lowercases the first letter of every object key, so the
/// PascalCase, camelCase and mixed casings servers use read with one set of names.
pub(crate) fn parse_json(what: &'static str, body: &[u8]) -> Result<Value, ApiError> {
    let mut value: Value = serde_json::from_slice(body).map_err(|error| {
        ApiError::incompatible(
            what,
            "a JSON body",
            format!("{} bytes that are not JSON ({})", body.len(), error.classify_name()),
        )
    })?;
    camel_case_keys(&mut value);
    Ok(value)
}

/// Lowercases the first character of every object key, recursively. When two keys differ
/// only in that letter, the one that was already camelCase wins.
pub(crate) fn camel_case_keys(value: &mut Value) {
    match value {
        Value::Object(map) => {
            let entries = std::mem::take(map);
            let mut renamed = Map::with_capacity(entries.len());
            let mut late = Vec::new();
            for (key, mut item) in entries {
                camel_case_keys(&mut item);
                let lowered = lower_first(&key);
                if lowered == key {
                    renamed.insert(key, item);
                } else {
                    late.push((lowered, item));
                }
            }
            for (key, item) in late {
                renamed.entry(key).or_insert(item);
            }
            *map = renamed;
        }
        Value::Array(items) => items.iter_mut().for_each(camel_case_keys),
        _ => {}
    }
}

fn lower_first(key: &str) -> String {
    let mut characters = key.chars();
    match characters.next() {
        Some(first) if first.is_ascii_uppercase() => {
            let mut lowered = String::with_capacity(key.len());
            lowered.push(first.to_ascii_lowercase());
            lowered.push_str(characters.as_str());
            lowered
        }
        _ => key.to_owned(),
    }
}

/// Names a serde_json error category without quoting input.
trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "I/O error",
            serde_json::error::Category::Syntax => "syntax error",
            serde_json::error::Category::Data => "unexpected data",
            serde_json::error::Category::Eof => "truncated",
        }
    }
}

/// A string at `pointer` (JSON Pointer, camelCase names), if there is one.
pub(crate) fn text_at<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding_escapes_reserved_characters() {
        let body = form_body(&[
            ("grant_type", "password"),
            ("username", "a+b@example.com"),
            ("password", "AbC/12+=="),
            ("scope", "api offline_access"),
        ]);
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "grant_type=password&username=a%2Bb%40example.com&password=AbC%2F12%2B%3D%3D&scope=api%20offline_access"
        );
        assert!(body.capacity() >= body.len());
        assert_eq!(form_body(&[("é", "~")]).as_slice(), b"%C3%A9=~");
    }

    #[test]
    fn json_bodies_fit_their_buffer() {
        #[derive(Serialize)]
        struct Body<'a> {
            email: &'a str,
        }
        let body = json_body(&Body { email: "a@b.c" }, 64);
        assert_eq!(body.as_slice(), br#"{"email":"a@b.c"}"#);
        assert_eq!(body.capacity(), 64);
    }

    #[test]
    fn keys_of_either_casing_read_as_camel_case() {
        let mut value: Value = serde_json::from_str(
            r#"{"Key":"k","access_token":"t","UserDecryptionOptions":{"MasterPasswordUnlock":{"Kdf":{"KdfType":0}}},"List":[{"Name":"n"}],"name":"camel","Name":"pascal"}"#,
        )
        .unwrap();
        camel_case_keys(&mut value);
        assert_eq!(value["key"], "k");
        assert_eq!(value["access_token"], "t");
        assert_eq!(value["userDecryptionOptions"]["masterPasswordUnlock"]["kdf"]["kdfType"], 0);
        assert_eq!(value["list"][0]["name"], "n");
        assert_eq!(value["name"], "camel");
        assert_eq!(text_at(&value, "/userDecryptionOptions/missing"), None);
        assert_eq!(text_at(&value, "/key"), Some("k"));
    }

    #[test]
    fn non_json_bodies_are_described_not_quoted() {
        let error = parse_json("prelogin response", b"<html>secret</html>").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(prelogin response): expected a JSON body | received: 19 bytes that are not JSON (syntax error)"
        );
    }
}
