// SPDX-License-Identifier: GPL-3.0-or-later

//! Writers the library does not need but its tests do: sealed blobs, signed-object
//! stand-ins, RSA-encrypted organization keys and whole test accounts. They are built from
//! the crate's own primitives so fixtures for both item formats can be made in tests.

use rand_core::CryptoRng;
use rsa::pkcs8::DecodePrivateKey;
use serde_json::Value;

use super::cbor::write;
use super::cose::{enc_structure, encode_encrypt0};
use super::encoding::{b64_decode, b64_encode};
use super::keys::{SymmetricAlgorithm, SymmetricKey};
use super::primitives::{aes256_gcm_encrypt, pad_to_minimum};
use super::test_vectors::v2;
use super::unlock::{UnlockedAccount, WrappedAccountKeys, unlock_with_user_key};
use super::{ContentFormat, EncString};

/// A structurally valid COSE_Sign1 in `namespace` with a dummy signature, standing in for
/// the server's signed objects, whose signatures this crate does not verify.
pub(crate) fn fake_signed_object(namespace: i64) -> String {
    let mut protected = Vec::new();
    write::map(&mut protected, 4);
    write::int(&mut protected, 1);
    write::int(&mut protected, -48);
    write::int(&mut protected, 3);
    write::int(&mut protected, 60);
    write::int(&mut protected, 4);
    write::bytes(&mut protected, &[0; 16]);
    write::int(&mut protected, -80_000);
    write::int(&mut protected, namespace);
    let mut out = Vec::new();
    write::array(&mut out, 4);
    write::bytes(&mut out, &protected);
    write::map(&mut out, 0);
    write::bytes(&mut out, &[0xa0]);
    write::bytes(&mut out, &[0; 8]);
    b64_encode(&out)
}

/// The PKCS#8 DER of the V2 test vector's RSA key. Test accounts re-wrap it, so no test
/// has to generate an RSA key.
pub(crate) fn test_private_key_der() -> Vec<u8> {
    let user_key = SymmetricKey::from_bytes(&b64_decode("t", v2::USER_KEY).unwrap()).unwrap();
    let wrapped: EncString = v2::WRAPPED_PRIVATE_KEY.parse().unwrap();
    wrapped.decrypt(&user_key).unwrap().bytes.expose().to_vec()
}

/// Encrypts `plaintext` to the public half of the test private key as a type 4 EncString
/// (RSA-OAEP-SHA1), the way the server hands out organization keys.
pub(crate) fn encrypt_to_test_private_key(plaintext: &[u8], rng: &mut impl CryptoRng) -> String {
    let private = rsa::PrivateKey::from_pkcs8_der(&test_private_key_der()).unwrap();
    let data = private.to_public_key().encrypt(rng, rsa::Oaep::<sha1::Sha1>::new(), plaintext);
    EncString::RsaOaepSha1 { data: data.unwrap() }.to_string()
}

/// The wrapped keys of a test account, owned.
pub(crate) struct TestAccountKeys {
    pub(crate) wrapped_private_key: String,
    pub(crate) wrapped_signing_key: Option<String>,
    pub(crate) signed_public_key: Option<String>,
    pub(crate) security_state: Option<String>,
}

impl TestAccountKeys {
    pub(crate) fn as_wrapped(&self) -> WrappedAccountKeys<'_> {
        WrappedAccountKeys {
            wrapped_private_key: Some(&self.wrapped_private_key),
            wrapped_signing_key: self.wrapped_signing_key.as_deref(),
            signed_public_key: self.signed_public_key.as_deref(),
            security_state: self.security_state.as_deref(),
        }
    }
}

/// Wrapped keys of an account with `user_key` and the test private key: V1 (type 2
/// private key) for an AES-CBC-HMAC user key, V2 (type 7 private key, signing key and
/// stand-in signed objects) for an XAES-256-GCM one.
pub(crate) fn test_account_keys(
    user_key: &SymmetricKey,
    rng: &mut impl CryptoRng,
) -> TestAccountKeys {
    let der = test_private_key_der();
    if user_key.algorithm() == SymmetricAlgorithm::Aes256CbcHmac {
        let wrapped = EncString::encrypt(user_key, &der, ContentFormat::OctetStream, rng);
        TestAccountKeys {
            wrapped_private_key: wrapped.unwrap().to_string(),
            wrapped_signing_key: None,
            signed_public_key: None,
            security_state: None,
        }
    } else {
        let wrapped = EncString::encrypt(user_key, &der, ContentFormat::Pkcs8PrivateKey, rng);
        TestAccountKeys {
            wrapped_private_key: wrapped.unwrap().to_string(),
            // Present but never opened by the unlock, so any type 7 value serves.
            wrapped_signing_key: Some(v2::WRAPPED_SIGNING_KEY.to_owned()),
            signed_public_key: Some(fake_signed_object(1)),
            security_state: Some(fake_signed_object(2)),
        }
    }
}

/// An unlocked test account with `user_key` (see [`test_account_keys`]).
pub(crate) fn test_account(user_key: &SymmetricKey, rng: &mut impl CryptoRng) -> UnlockedAccount {
    let keys = test_account_keys(user_key, rng);
    unlock_with_user_key(user_key.duplicate(), &keys.as_wrapped()).unwrap()
}

/// Seals `content` (a `CipherBlobV1` as JSON) into a blob under `item_key`, as a writer
/// would: a fresh A256GCM content key wrapped by the item key, and a padded CBOR envelope
/// with both namespaces set.
pub(crate) fn seal_blob(
    item_key: &SymmetricKey,
    content: &Value,
    rng: &mut impl CryptoRng,
) -> String {
    let mut kid = [0u8; 16];
    rng.fill_bytes(&mut kid);
    let mut key_bytes = [0u8; 32];
    rng.fill_bytes(&mut key_bytes);
    let mut cose_key = Vec::new();
    write::map(&mut cose_key, 5);
    write::int(&mut cose_key, 1); // kty: Symmetric
    write::int(&mut cose_key, 4);
    write::int(&mut cose_key, 2); // kid
    write::bytes(&mut cose_key, &kid);
    write::int(&mut cose_key, 3); // alg: A256GCM
    write::int(&mut cose_key, 3);
    write::int(&mut cose_key, 4); // key_ops: decrypt
    write::array(&mut cose_key, 1);
    write::int(&mut cose_key, 4);
    write::int(&mut cose_key, -1); // k
    write::bytes(&mut cose_key, &key_bytes);
    let content_key = SymmetricKey::from_cose_key(&cose_key).unwrap();
    let wrapped_cek = content_key.wrap_with(item_key, rng).unwrap().to_string();

    let mut plaintext = Vec::new();
    write::map(&mut plaintext, 2);
    write::text(&mut plaintext, "version");
    write::text(&mut plaintext, "1");
    write::text(&mut plaintext, "content");
    json_to_cbor(content, &mut plaintext);
    pad_to_minimum(&mut plaintext, 64);

    let mut protected = Vec::new();
    write::map(&mut protected, 5);
    write::int(&mut protected, 1);
    write::int(&mut protected, 3);
    write::int(&mut protected, 3);
    write::text(&mut protected, "application/x.bitwarden.cbor-padded");
    write::int(&mut protected, 4);
    write::bytes(&mut protected, &kid);
    write::int(&mut protected, -80_002);
    write::int(&mut protected, 2);
    write::int(&mut protected, -80_001);
    write::int(&mut protected, 1);
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut nonce);
    let sealed =
        aes256_gcm_encrypt(&key_bytes, &nonce, &enc_structure(&protected), &plaintext).unwrap();
    serde_json::json!({
        "format_version": 1,
        "wrapped_cek": wrapped_cek,
        "envelope": b64_encode(&encode_encrypt0(&protected, &nonce, &sealed)),
    })
    .to_string()
}

fn json_to_cbor(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(number) => write::int(out, number.as_i64().unwrap()),
        Value::String(text) => write::text(out, text),
        Value::Array(items) => {
            write::array(out, items.len());
            items.iter().for_each(|item| json_to_cbor(item, out));
        }
        Value::Object(entries) => {
            write::map(out, entries.len());
            for (key, item) in entries {
                write::text(out, key);
                json_to_cbor(item, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::cipher::{ItemKey, open_sealed_blob};
    use crate::crypto::test_rng::{HashRng, ScriptedRng};
    use crate::crypto::unlock::{AccountVersion, decrypt_organization_key};

    #[test]
    fn sealed_blobs_open_with_the_reader() {
        let mut rng = ScriptedRng::new(&[]);
        let item_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
        let content = serde_json::json!({
            "name": "n",
            "notes": null,
            "typeData": {"type": "login", "username": "u", "uris": [{"uri": "https://x", "match": 3}]},
            "fields": [{"name": "f", "value": "v", "type": 1, "linkedId": null}],
        });
        let sealed = seal_blob(&item_key, &content, &mut rng);
        let opened = open_sealed_blob(&ItemKey::Item(item_key), &sealed).unwrap();
        let parsed: Value = serde_json::from_str(opened.json()).unwrap();
        assert_eq!(parsed, content);
    }

    #[test]
    fn test_accounts_of_both_versions_open_organization_keys() {
        let mut rng = HashRng::new(1);
        for (user_key, version) in [
            (SymmetricKey::generate_aes256_cbc_hmac(&mut rng), AccountVersion::V1),
            (SymmetricKey::generate_xaes256_gcm(&mut rng), AccountVersion::V2),
        ] {
            let account = test_account(&user_key, &mut rng);
            assert_eq!(account.version(), version);
            let organization_key = SymmetricKey::generate_aes256_cbc_hmac(&mut rng);
            let wrapped =
                encrypt_to_test_private_key(organization_key.expose_for_tests(), &mut rng);
            assert!(wrapped.starts_with("4."), "expected a type 4 EncString | received: {wrapped}");
            let opened =
                decrypt_organization_key(account.private_key().unwrap(), &wrapped, &mut rng)
                    .unwrap();
            assert_eq!(opened.id(), organization_key.id());
        }
    }
}
