// SPDX-License-Identifier: GPL-3.0-or-later

//! From the server's account fields and the master password to the user key and the RSA
//! private key, for V1 and V2 accounts; and organization keys.
//!
//! # What a V2 unlock does not verify
//!
//! A V2 account also carries an ML-DSA-44 signing key, a public key signed with it and a
//! signed security state. This module checks that those fields are present and shaped as
//! signed objects of the right namespace, but it does not verify the signatures:
//!
//! - not verified: `signedPublicKey`. Its signature binds the account's RSA public key to
//!   the signing key; it protects people who encrypt to this account (organization admins
//!   sharing keys), not a client that only decrypts.
//! - not verified: `securityState`. Its version decides whether a writer must seal items as
//!   blobs and must refuse a downgrade to field-level encryption. A server that rewrites it
//!   could make a writer downgrade; a reader is unaffected because it reads both formats.
//!
//! Both are optional for a read-only client and needed by a writing client. Verifying them
//! needs ML-DSA-44, which this crate does not depend on yet.

use rand_core::CryptoRng;

use super::cbor::{self, Value};
use super::enc_string::{EncString, into_secret};
use super::encoding::b64_decode;
use super::kdf::{Kdf, MasterKey};
use super::keys::{RsaPrivateKey, SymmetricAlgorithm, SymmetricKey};
use super::{ContentFormat, CryptoError};

/// Account cryptography version, decided by the form of the wrapped private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountVersion {
    /// AES-CBC-HMAC user key, type 2 private key.
    V1,
    /// XAES-256-GCM user key, type 7 private key, signature key pair and security state.
    V2,
}

/// The master password unlock fields: `userDecryption.masterPasswordUnlock` in sync, or
/// `UserDecryptionOptions.MasterPasswordUnlock` in the token response.
#[derive(Debug, Clone, Copy)]
pub struct MasterPasswordUnlock<'a> {
    /// `kdf`, validated.
    pub kdf: Kdf,
    /// `salt`, or the account email when the server sends null.
    pub salt: &'a str,
    /// `masterKeyEncryptedUserKey` (or the legacy `Key`).
    pub master_key_wrapped_user_key: &'a str,
}

/// The wrapped account keys: `profile.accountKeys` (or the legacy `privateKey`).
/// Absent and null fields are `None`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WrappedAccountKeys<'a> {
    /// `publicKeyEncryptionKeyPair.wrappedPrivateKey`.
    pub wrapped_private_key: Option<&'a str>,
    /// `signatureKeyPair.wrappedSigningKey`, V2 only.
    pub wrapped_signing_key: Option<&'a str>,
    /// `publicKeyEncryptionKeyPair.signedPublicKey`, V2 only.
    pub signed_public_key: Option<&'a str>,
    /// `securityState.securityState`, V2 only.
    pub security_state: Option<&'a str>,
}

/// An unlocked account.
#[derive(Debug)]
pub struct UnlockedAccount {
    version: AccountVersion,
    user_key: SymmetricKey,
    private_key: Result<RsaPrivateKey, CryptoError>,
}

impl UnlockedAccount {
    /// The account version.
    #[must_use]
    pub fn version(&self) -> AccountVersion {
        self.version
    }

    /// The user key: owner key of personal items and folders.
    #[must_use]
    pub fn user_key(&self) -> &SymmetricKey {
        &self.user_key
    }

    /// The RSA private key, needed for organization keys.
    ///
    /// A V1 account unlocks even when its private key is missing or does not decrypt, as
    /// the official clients do; organization items are then unavailable and this returns
    /// the reason.
    ///
    /// # Errors
    /// Why the private key is unavailable.
    pub fn private_key(&self) -> Result<&RsaPrivateKey, CryptoError> {
        self.private_key.as_ref().map_err(Clone::clone)
    }
}

/// Derives the master key, decrypts the user key and the private key.
///
/// # Errors
/// [`CryptoError::WrongPassword`] when the password (or salt, or KDF) is wrong;
/// [`CryptoError::InvalidKdf`], [`CryptoError::Malformed`],
/// [`CryptoError::InconsistentAccount`] or [`CryptoError::WrongKey`] for bad server data.
pub fn unlock_with_master_password(
    password: &str,
    unlock: &MasterPasswordUnlock<'_>,
    keys: &WrappedAccountKeys<'_>,
) -> Result<UnlockedAccount, CryptoError> {
    let master_key = MasterKey::derive(password, unlock.salt, &unlock.kdf)?;
    let user_key = decrypt_user_key(&master_key, unlock.master_key_wrapped_user_key)?;
    unlock_with_user_key(user_key, keys)
}

/// Decrypts the master-key-wrapped user key: type 2 under the stretched master key, or the
/// legacy type 0 under the master key itself.
///
/// # Errors
/// [`CryptoError::WrongPassword`] when the MAC fails (type 2) or the plaintext is not a key
/// (type 0, which has no MAC). Other errors mean the server data is malformed.
pub fn decrypt_user_key(
    master_key: &MasterKey,
    wrapped_user_key: &str,
) -> Result<SymmetricKey, CryptoError> {
    let wrapped: EncString = wrapped_user_key.parse()?;
    match &wrapped {
        EncString::AesCbc256HmacSha256 { .. } => {
            let stretched = master_key.stretch();
            let (_, plaintext) = wrapped.decrypt_raw(&stretched).map_err(|error| match error {
                CryptoError::Unauthentic { .. } => CryptoError::WrongPassword,
                other => other,
            })?;
            SymmetricKey::from_bytes(&plaintext)
        }
        EncString::AesCbc256 { .. } => {
            // No MAC: a wrong key shows up as bad padding or a plaintext of the wrong size.
            let plaintext = wrapped
                .decrypt_type0(master_key.expose())
                .map_err(|_| CryptoError::WrongPassword)?;
            if plaintext.len() != 64 {
                return Err(CryptoError::WrongPassword);
            }
            SymmetricKey::from_bytes(&plaintext)
        }
        other => Err(CryptoError::unsupported(
            "master-key-wrapped user key",
            "a type 2 or legacy type 0 EncString",
            format!("type {}", other.type_number()),
        )),
    }
}

/// Finishes an unlock from a decrypted user key: decides the account version, checks that
/// the fields agree with it, and decrypts the private key.
///
/// # Errors
/// [`CryptoError::InconsistentAccount`] when fields contradict the version,
/// [`CryptoError::WrongKey`] when the user key does not match the version, and decryption
/// errors of the V2 private key (a V1 private key failure is kept in the result instead).
pub fn unlock_with_user_key(
    user_key: SymmetricKey,
    keys: &WrappedAccountKeys<'_>,
) -> Result<UnlockedAccount, CryptoError> {
    let wrapped_private_key = keys.wrapped_private_key.map(str::parse::<EncString>).transpose()?;
    let version = match wrapped_private_key {
        Some(EncString::CoseEncrypt0 { .. }) => AccountVersion::V2,
        _ => AccountVersion::V1,
    };

    match version {
        AccountVersion::V1 => {
            for (field, value) in [
                ("signatureKeyPair.wrappedSigningKey", keys.wrapped_signing_key),
                ("securityState", keys.security_state),
            ] {
                if value.is_some() {
                    return Err(CryptoError::InconsistentAccount {
                        what: field,
                        expected: "null on a V1 account (type 2 private key)",
                        received: "a value".to_owned(),
                    });
                }
            }
            user_key.require("V1 user key", SymmetricAlgorithm::Aes256CbcHmac)?;
            let private_key = match &wrapped_private_key {
                Some(wrapped) => decrypt_private_key(&user_key, wrapped, None),
                None => Err(CryptoError::InconsistentAccount {
                    what: "wrappedPrivateKey",
                    expected: "a wrapped private key",
                    received: "null".to_owned(),
                }),
            };
            Ok(UnlockedAccount { version, user_key, private_key })
        }
        AccountVersion::V2 => {
            let required = [
                ("signatureKeyPair.wrappedSigningKey", keys.wrapped_signing_key),
                ("publicKeyEncryptionKeyPair.signedPublicKey", keys.signed_public_key),
                ("securityState.securityState", keys.security_state),
            ];
            for (field, value) in required {
                if value.is_none() {
                    return Err(CryptoError::InconsistentAccount {
                        what: field,
                        expected: "a value on a V2 account (type 7 private key)",
                        received: "null".to_owned(),
                    });
                }
            }
            user_key.require("V2 user key", SymmetricAlgorithm::XAes256Gcm)?;
            let Some(wrapped) = &wrapped_private_key else {
                return Err(CryptoError::malformed(
                    "wrappedPrivateKey",
                    "a type 7 EncString",
                    "nothing",
                ));
            };
            let private_key =
                decrypt_private_key(&user_key, wrapped, Some(ContentFormat::Pkcs8PrivateKey))?;
            // not verified: signatures; see the module documentation. Shape and namespace are
            // checked so swapped or truncated fields fail here.
            check_signed_object(
                "signedPublicKey",
                keys.signed_public_key.unwrap_or_default(),
                NAMESPACE_PUBLIC_KEY,
            )?;
            check_signed_object(
                "securityState",
                keys.security_state.unwrap_or_default(),
                NAMESPACE_SECURITY_STATE,
            )?;
            Ok(UnlockedAccount { version, user_key, private_key: Ok(private_key) })
        }
    }
}

fn decrypt_private_key(
    user_key: &SymmetricKey,
    wrapped: &EncString,
    expected_format: Option<ContentFormat>,
) -> Result<RsaPrivateKey, CryptoError> {
    let (format, plaintext) = wrapped.decrypt_raw(user_key)?;
    if format != expected_format {
        return Err(CryptoError::malformed(
            "wrapped private key content type",
            "284 (PKCS#8) for type 7, none for type 2",
            format!("{format:?}"),
        ));
    }
    RsaPrivateKey::from_pkcs8_der(into_secret(plaintext))
}

/// Decrypts an organization key (`profile.organizations[].key`, RSA types 3 to 6) with the
/// account's private key. `rng` blinds the RSA operation.
///
/// # Errors
/// [`CryptoError::Unauthentic`] when OAEP decoding fails, [`CryptoError::Malformed`] when
/// the plaintext is not a key.
pub fn decrypt_organization_key(
    private_key: &RsaPrivateKey,
    wrapped_organization_key: &str,
    rng: &mut impl CryptoRng,
) -> Result<SymmetricKey, CryptoError> {
    let wrapped: EncString = wrapped_organization_key.parse()?;
    let plaintext = private_key.decrypt(&wrapped, rng)?;
    SymmetricKey::from_bytes(plaintext.expose())
}

/// Signed-object namespace of `signedPublicKey`.
const NAMESPACE_PUBLIC_KEY: i128 = 1;
/// Signed-object namespace of `securityState`.
const NAMESPACE_SECURITY_STATE: i128 = 2;
/// Private-use COSE header label carrying the signed-object namespace.
const LABEL_SIGNATURE_NAMESPACE: i128 = -80_000;

/// Checks that `text` is base64 of an untagged COSE_Sign1 with an embedded payload, CBOR
/// content type and the expected namespace. Does not check the signature.
fn check_signed_object(what: &'static str, text: &str, namespace: i128) -> Result<(), CryptoError> {
    let bytes = b64_decode(what, text)?;
    let value = cbor::decode(what, &bytes)?;
    let Value::Array(items) = &value else {
        return Err(CryptoError::malformed(what, "a COSE_Sign1 array of 4 items", value.kind()));
    };
    let [Value::Bytes(protected), Value::Map(_), Value::Bytes(_), Value::Bytes(_)] =
        items.as_slice()
    else {
        return Err(CryptoError::malformed(
            what,
            "a COSE_Sign1 of protected bytes, header map, payload bytes and signature bytes",
            value.kind(),
        ));
    };
    let header = cbor::decode(what, protected)?;
    let header = header.as_map(what)?;
    match Value::map_get_int(header, LABEL_SIGNATURE_NAMESPACE) {
        Some(Value::Int(found)) if *found == namespace => {}
        other => {
            return Err(CryptoError::InconsistentAccount {
                what,
                expected: if namespace == NAMESPACE_PUBLIC_KEY {
                    "a signed object of namespace 1 (public key)"
                } else {
                    "a signed object of namespace 2 (security state)"
                },
                received: other.map_or_else(|| "no namespace".to_owned(), Value::kind),
            });
        }
    }
    match Value::map_get_int(header, 3) {
        Some(Value::Int(60)) => Ok(()),
        other => Err(CryptoError::malformed(
            what,
            "content type 60 (CBOR)",
            other.map_or_else(|| "nothing".to_owned(), Value::kind),
        )),
    }
}

#[cfg(test)]
mod tests;
