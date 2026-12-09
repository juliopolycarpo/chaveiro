// SPDX-License-Identifier: GPL-3.0-or-later

//! A secure note item to write, and its encryption into the fields of a cipher request.
//!
//! A note is the parts every item has (name, notes, custom fields) and `secureNote`, which
//! holds only `type`: a plain number, `0` for the one kind there is. The official clients
//! send it as such (`bitwarden/clients` `libs/common/src/vault/models/request/
//! cipher.request.ts`, `case CipherType.SecureNote`; `domain/secure-note.ts` and
//! `enums/secure-note-type.enum.ts`, `SecureNoteType.Generic = 0`), and so does the SDK
//! (`bitwarden/sdk-internal` `crates/bitwarden-vault/src/cipher/secure_note.rs`, a
//! `#[repr(u8)]` enum with `Generic = 0` only).

use std::fmt;

use rand_core::CryptoRng;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::login::{CustomField, encrypt_common};
use crate::crypto::CryptoError;
use crate::crypto::keys::SymmetricKey;

/// `secureNote.type` of a generic note, the only kind the clients make.
pub(crate) const GENERIC_NOTE_TYPE: u8 = 0;

/// The content of a secure note item to create, or to replace an existing one's with.
///
/// The notes and hidden fields are wiped on drop and left out of `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NoteItem {
    /// The item name; must not be empty.
    pub name: String,
    /// The note itself.
    pub notes: Option<Zeroizing<String>>,
    /// Custom fields, in order.
    pub fields: Vec<CustomField>,
    /// Shown among the favorites.
    pub favorite: bool,
    /// The folder, one of [`super::Vault::folders`]; `None` for no folder.
    pub folder_id: Option<String>,
}

impl fmt::Debug for NoteItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoteItem")
            .field("name", &self.name)
            .field("notes", &self.notes.as_ref().map(|_| "<redacted>"))
            .field("fields", &self.fields)
            .field("favorite", &self.favorite)
            .field("folder_id", &self.folder_id)
            .finish()
    }
}

/// The encrypted parts of a cipher request for `item`: `name`, `notes`, `fields`, each
/// text an EncString under `key`, the item key, and `secureNote` with its plain type.
pub(crate) fn encrypt_note(
    item: &NoteItem,
    key: &SymmetricKey,
    rng: &mut impl CryptoRng,
) -> Result<Map<String, Value>, CryptoError> {
    let notes = item.notes.as_deref().map(String::as_str);
    let mut body = encrypt_common(&item.name, notes, &item.fields, key, rng)?;
    body.insert("secureNote".into(), json!({"type": GENERIC_NOTE_TYPE}));
    Ok(body)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::crypto::cipher::decrypt_field;
    use crate::crypto::test_rng::HashRng;

    pub(crate) fn sample_note() -> NoteItem {
        NoteItem {
            name: "Wifi at home".into(),
            notes: Some(Zeroizing::new("network passphrase lives here".into())),
            fields: vec![CustomField::hidden("router-pin", Zeroizing::new("pin-90817".into()))],
            favorite: true,
            folder_id: None,
        }
    }

    #[test]
    fn a_note_encrypts_its_texts_and_keeps_the_generic_type_in_plain() {
        let mut rng = HashRng::new(21);
        let key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let body = Value::Object(encrypt_note(&sample_note(), &key, &mut rng).unwrap());
        let serialized = body.to_string();
        for plain in ["Wifi at home", "network passphrase", "pin-90817", "router-pin"] {
            assert!(
                !serialized.contains(plain),
                "(request body): expected no plaintext | received: {plain:?} in it"
            );
        }
        assert_eq!(body["secureNote"], json!({"type": 0}), "(secureNote): expected type 0");
        let text = |value: &Value| decrypt_field(&key, value.as_str().unwrap()).unwrap();
        assert_eq!(text(&body["notes"]).as_str(), "network passphrase lives here");
        assert_eq!(text(&body["fields"][0]["value"]).as_str(), "pin-90817");
        let debug = format!("{:?}", sample_note());
        assert!(!debug.contains("passphrase") && !debug.contains("pin-90817"), "{debug}");
    }
}
