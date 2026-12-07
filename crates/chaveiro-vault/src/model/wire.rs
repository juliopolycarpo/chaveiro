// SPDX-License-Identifier: GPL-3.0-or-later

//! Serde shapes of the sync response, read after
//! [`crate::api::camel_case_keys`] so PascalCase and camelCase servers read alike.
//! Unknown fields are ignored; `null` reads as absent or empty everywhere.

use serde::{Deserialize, Deserializer};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::crypto::CryptoError;
use crate::crypto::cipher::decrypt_field;
use crate::crypto::keys::SymmetricKey;

/// Reads `null` as the type's default (an empty list, `false`).
fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Reads an integer sent as a number or as a numeric string.
fn lenient_int<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    Ok(match Option::<Value>::deserialize(deserializer)? {
        Some(Value::Number(number)) => number.as_i64(),
        Some(Value::String(text)) => text.trim().parse().ok(),
        _ => None,
    })
}

/// The parts of `GET /api/sync` this client reads.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SyncResponse {
    pub(crate) profile: Profile,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) folders: Vec<FolderWire>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) collections: Vec<CollectionWire>,
    /// Items stay as JSON until each is read on its own, so one item the client cannot
    /// read does not fail the sync.
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) ciphers: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Profile {
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) organizations: Vec<OrganizationWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OrganizationWire {
    pub(crate) id: String,
    /// The organization key, RSA-encrypted to this account; null until the membership is
    /// confirmed.
    #[serde(default)]
    pub(crate) key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FolderWire {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CollectionWire {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) organization_id: Option<String>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    /// When set, shown instead of the decrypted name.
    #[serde(default)]
    pub(crate) default_user_collection_email: Option<String>,
}

/// One item of the sync response.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CipherWire {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) organization_id: Option<String>,
    #[serde(default)]
    pub(crate) folder_id: Option<String>,
    #[serde(rename = "type", default, deserialize_with = "lenient_int")]
    pub(crate) item_type: Option<i64>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) notes: Option<String>,
    /// The item key wrapped by the owner key.
    #[serde(default)]
    pub(crate) key: Option<String>,
    /// A sealed blob as a JSON string, or absent. Older servers sent an object here.
    #[serde(default)]
    pub(crate) data: Option<Value>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) favorite: bool,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) collection_ids: Vec<String>,
    #[serde(default)]
    pub(crate) revision_date: Option<String>,
    #[serde(default)]
    pub(crate) deleted_date: Option<String>,
    #[serde(default)]
    pub(crate) archived_date: Option<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) fields: Vec<FieldWire<String>>,
    #[serde(default)]
    pub(crate) login: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) card: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) identity: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) ssh_key: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) bank_account: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) drivers_license: Option<TypeFields<String>>,
    #[serde(default)]
    pub(crate) passport: Option<TypeFields<String>>,
}

impl CipherWire {
    /// `data` when it holds a sealed blob.
    pub(crate) fn sealed_blob(&self) -> Option<&str> {
        match &self.data {
            Some(Value::String(text)) if crate::crypto::cipher::is_sealed_blob(text) => Some(text),
            _ => None,
        }
    }
}

/// The value of one item field: an EncString (`String`) in field-level items, or the
/// decrypted text ([`SecretText`]) inside a sealed blob.
pub(crate) trait FieldText {
    /// The plaintext, decrypting with `key` when needed.
    fn text(&self, key: &SymmetricKey) -> Result<Zeroizing<String>, CryptoError>;
    /// True when there is nothing in it.
    fn is_blank(&self) -> bool;
}

impl FieldText for String {
    fn text(&self, key: &SymmetricKey) -> Result<Zeroizing<String>, CryptoError> {
        decrypt_field(key, self)
    }

    fn is_blank(&self) -> bool {
        self.is_empty()
    }
}

/// Decrypted text from a sealed blob, wiped on drop.
#[derive(Deserialize)]
#[serde(transparent)]
pub(crate) struct SecretText(Zeroizing<String>);

impl FieldText for SecretText {
    fn text(&self, _key: &SymmetricKey) -> Result<Zeroizing<String>, CryptoError> {
        Ok(Zeroizing::new(String::from(self.0.as_str())))
    }

    fn is_blank(&self) -> bool {
        self.0.is_empty()
    }
}

/// The per-type fields this client reads, as one flat struct: legacy items keep them in
/// `login`, `card`, … and blobs in `typeData`, with the same names except the SSH
/// fingerprint (`keyFingerprint` in legacy items).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "S: Deserialize<'de>"))]
pub(crate) struct TypeFields<S> {
    pub(crate) username: Option<S>,
    pub(crate) password: Option<S>,
    pub(crate) totp: Option<S>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) uris: Vec<UriFields<S>>,
    pub(crate) brand: Option<S>,
    pub(crate) number: Option<S>,
    pub(crate) code: Option<S>,
    pub(crate) first_name: Option<S>,
    pub(crate) last_name: Option<S>,
    pub(crate) surname: Option<S>,
    pub(crate) given_name: Option<S>,
    pub(crate) ssn: Option<S>,
    pub(crate) passport_number: Option<S>,
    pub(crate) license_number: Option<S>,
    pub(crate) bank_name: Option<S>,
    pub(crate) account_number: Option<S>,
    pub(crate) pin: Option<S>,
    pub(crate) private_key: Option<S>,
    pub(crate) public_key: Option<S>,
    #[serde(alias = "keyFingerprint")]
    pub(crate) fingerprint: Option<S>,
}

impl<S> Default for TypeFields<S> {
    fn default() -> Self {
        Self {
            username: None,
            password: None,
            totp: None,
            uris: Vec::new(),
            brand: None,
            number: None,
            code: None,
            first_name: None,
            last_name: None,
            surname: None,
            given_name: None,
            ssn: None,
            passport_number: None,
            license_number: None,
            bank_name: None,
            account_number: None,
            pin: None,
            private_key: None,
            public_key: None,
            fingerprint: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "S: Deserialize<'de>"))]
pub(crate) struct UriFields<S> {
    pub(crate) uri: Option<S>,
}

/// A custom field.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "S: Deserialize<'de>"))]
pub(crate) struct FieldWire<S> {
    #[serde(rename = "type", default, deserialize_with = "lenient_int")]
    pub(crate) kind: Option<i64>,
    pub(crate) name: Option<S>,
    pub(crate) value: Option<S>,
}

/// The content of a sealed blob (`CipherBlobV1`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BlobCipher {
    pub(crate) name: Option<SecretText>,
    pub(crate) notes: Option<SecretText>,
    #[serde(default)]
    pub(crate) type_data: Option<TypeFields<SecretText>>,
    #[serde(default, deserialize_with = "null_default")]
    pub(crate) fields: Vec<FieldWire<SecretText>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nulls_and_numeric_strings_read_leniently() {
        let cipher: CipherWire = serde_json::from_str(
            r#"{"id":"c1","type":"5","favorite":null,"collectionIds":null,"fields":null,"sshKey":{"privateKey":"2.a","keyFingerprint":"2.f","uris":null}}"#,
        )
        .unwrap();
        assert_eq!(cipher.item_type, Some(5));
        assert!(!cipher.favorite);
        assert!(cipher.collection_ids.is_empty() && cipher.fields.is_empty());
        assert!(cipher.sealed_blob().is_none());
        let ssh = cipher.ssh_key.unwrap();
        assert_eq!(ssh.fingerprint.as_deref(), Some("2.f"));
        assert!(ssh.uris.is_empty());
    }

    #[test]
    fn sealed_blobs_are_recognised_only_as_strings() {
        let blob: CipherWire =
            serde_json::from_str(r#"{"id":"c","data":"{\"format_version\":1}"}"#).unwrap();
        assert_eq!(blob.sealed_blob(), Some(r#"{"format_version":1}"#));
        let object: CipherWire =
            serde_json::from_str(r#"{"id":"c","data":{"format_version":1}}"#).unwrap();
        assert!(object.sealed_blob().is_none());
    }

    #[test]
    fn null_lists_in_the_sync_response_read_as_empty() {
        let sync: SyncResponse = serde_json::from_str(
            r#"{"profile":{"organizations":null},"folders":null,"collections":null,"ciphers":null}"#,
        )
        .unwrap();
        assert!(sync.profile.organizations.is_empty() && sync.ciphers.is_empty());
        assert!(sync.folders.is_empty() && sync.collections.is_empty());
    }
}
