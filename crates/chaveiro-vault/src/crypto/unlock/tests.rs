// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::crypto::cbor::write;
use crate::crypto::encoding::b64_encode;
use crate::crypto::test_rng::ScriptedRng;
use crate::crypto::test_vectors::{PASSWORD, legacy, sha256_hex, v1, v2};

/// A structurally valid COSE_Sign1 in `namespace` with a dummy signature, standing in for
/// the server's signed objects, whose signatures this crate does not verify.
fn fake_signed_object(namespace: i64) -> String {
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

fn v2_keys<'a>(signed_public_key: &'a str, security_state: &'a str) -> WrappedAccountKeys<'a> {
    WrappedAccountKeys {
        wrapped_private_key: Some(v2::WRAPPED_PRIVATE_KEY),
        wrapped_signing_key: Some(v2::WRAPPED_SIGNING_KEY),
        signed_public_key: Some(signed_public_key),
        security_state: Some(security_state),
    }
}

fn v2_user_key() -> SymmetricKey {
    SymmetricKey::from_bytes(&b64_decode("t", v2::USER_KEY).unwrap()).unwrap()
}

/// The one test at realistic KDF cost: PBKDF2 with 600000 iterations.
#[test]
fn v1_account_unlocks_and_opens_its_organization_key() {
    let unlock = MasterPasswordUnlock {
        kdf: Kdf::Pbkdf2 { iterations: 600_000 },
        salt: v1::EMAIL,
        master_key_wrapped_user_key: v1::WRAPPED_USER_KEY,
    };
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(v1::WRAPPED_PRIVATE_KEY),
        ..Default::default()
    };
    let account = unlock_with_master_password(PASSWORD, &unlock, &keys).unwrap();

    assert_eq!(account.version(), AccountVersion::V1);
    assert_eq!(sha256_hex(account.user_key().expose_for_tests()), v1::USER_KEY_SHA256);
    assert_eq!(account.user_key().id().to_string(), v1::USER_KEY_ID);
    let private_key = account.private_key().unwrap();
    assert_eq!(sha256_hex(private_key.pkcs8_der()), v1::PRIVATE_KEY_SHA256);

    let mut rng = ScriptedRng::new(&[]);
    for wrapped in [v1::ORGANIZATION_KEY, v1::ORGANIZATION_KEY_TYPE3, v1::ORGANIZATION_KEY_TYPE6] {
        let organization_key = decrypt_organization_key(private_key, wrapped, &mut rng).unwrap();
        assert_eq!(organization_key.algorithm(), SymmetricAlgorithm::Aes256CbcHmac);
        assert_eq!(
            sha256_hex(organization_key.expose_for_tests()),
            v1::ORGANIZATION_KEY_SHA256,
            "{}",
            &wrapped[..2]
        );
    }

    let master_key = MasterKey::derive(PASSWORD, v1::EMAIL, &unlock.kdf).unwrap();
    assert_eq!(master_key.server_password_hash(PASSWORD).as_str(), v1::SERVER_PASSWORD_HASH);
}

#[test]
fn a_wrong_password_is_reported_as_such() {
    let unlock = MasterPasswordUnlock {
        kdf: Kdf::Argon2id { iterations: 2, memory_mib: 16, parallelism: 1 },
        salt: v1::EMAIL,
        master_key_wrapped_user_key: v2::WRAPPED_USER_KEY_ARGON2,
    };
    let error =
        unlock_with_master_password("not the password", &unlock, &WrappedAccountKeys::default())
            .unwrap_err();
    assert_eq!(error, CryptoError::WrongPassword);
}

#[test]
fn legacy_type0_user_key_opens_with_the_unstretched_master_key() {
    // SDK vector: a raw master key and a type 0 user key it wraps.
    let master_key: [u8; 32] = b64_decode("t", "hvBMMb1t79YssFZkpetYsM3deyVuQv4r88Uj9gvYe08=")
        .unwrap()
        .try_into()
        .unwrap();
    let user_key = decrypt_user_key(
        &MasterKey::from_bytes(master_key),
        "0.tn/heK4HLbbEe+yEkC+kvw==|8QM94f7aVTtjm/bmvRdVxOxiLiiZtHYYO7+oBdjFCkilncesx0iVrXPl+tMKqW+Jo7+FtZdPNsTrL6RdoG7i5QbCRVwK+9010+xm7MTQY8s=",
    )
    .unwrap();
    assert_eq!(
        &user_key.expose_for_tests()[..8],
        &[116, 170, 187, 43, 80, 212, 193, 202],
        "first bytes of the expected enc key"
    );
    assert_eq!(&user_key.expose_for_tests()[32..40], &[40, 245, 106, 140, 2, 225, 138, 213]);

    let error =
        decrypt_user_key(&MasterKey::from_bytes([1; 32]), legacy::WRAPPED_USER_KEY).unwrap_err();
    assert_eq!(error, CryptoError::WrongPassword);
}

#[test]
fn legacy_user_key_rewrapped_as_type0_reads_back() {
    // The legacy test account needs a second 600000-iteration derivation; instead its known
    // user key is wrapped as type 0 under a fixed master key.
    let master_key = [9u8; 32];
    let iv = [3u8; 16];
    let data =
        crate::crypto::primitives::aes256_cbc_encrypt(&master_key, &iv, &legacy::USER_KEY).unwrap();
    let wrapped = EncString::AesCbc256 { iv, data }.to_string();
    let user_key = decrypt_user_key(&MasterKey::from_bytes(master_key), &wrapped).unwrap();
    assert_eq!(user_key.expose_for_tests(), &legacy::USER_KEY);
}

#[test]
fn v2_account_unlocks_with_an_argon2id_master_key() {
    let unlock = MasterPasswordUnlock {
        kdf: Kdf::Argon2id { iterations: 2, memory_mib: 16, parallelism: 1 },
        salt: " Test@Bitwarden.com ",
        master_key_wrapped_user_key: v2::WRAPPED_USER_KEY_ARGON2,
    };
    let (public_key, state) = (fake_signed_object(1), fake_signed_object(2));
    let account =
        unlock_with_master_password(PASSWORD, &unlock, &v2_keys(&public_key, &state)).unwrap();
    assert_eq!(account.version(), AccountVersion::V2);
    assert_eq!(account.user_key().algorithm(), SymmetricAlgorithm::XAes256Gcm);
    assert_eq!(account.user_key().id().to_string(), "b16642850e9a7bd0fe6658f98e8dfdf1");
    assert!(account.private_key().unwrap().pkcs8_der().len() > 1000);
}

#[test]
fn v2_fields_must_all_be_present() {
    let (public_key, state) = (fake_signed_object(1), fake_signed_object(2));
    let mut keys = v2_keys(&public_key, &state);
    keys.security_state = None;
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &keys).unwrap_err().to_string(),
        "(securityState.securityState): expected a value on a V2 account (type 7 private key) | received: null"
    );
}

#[test]
fn v1_accounts_must_not_carry_v2_fields() {
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(v1::WRAPPED_PRIVATE_KEY),
        security_state: Some("x"),
        ..Default::default()
    };
    let user_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    assert_eq!(
        unlock_with_user_key(user_key, &keys).unwrap_err().to_string(),
        "(securityState): expected null on a V1 account (type 2 private key) | received: a value"
    );
}

#[test]
fn user_key_algorithm_must_match_the_account_version() {
    let (public_key, state) = (fake_signed_object(1), fake_signed_object(2));
    let cbc_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    assert_eq!(
        unlock_with_user_key(cbc_key, &v2_keys(&public_key, &state)).unwrap_err().to_string(),
        "(V2 user key): expected XAES-256-GCM | received: AES-256-CBC-HMAC"
    );
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(v1::WRAPPED_PRIVATE_KEY),
        ..Default::default()
    };
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &keys).unwrap_err().to_string(),
        "(V1 user key): expected AES-256-CBC-HMAC | received: XAES-256-GCM"
    );
}

#[test]
fn swapped_signed_objects_are_refused() {
    let (public_key, state) = (fake_signed_object(1), fake_signed_object(2));
    assert_eq!(
        unlock_with_user_key(v2_user_key(), &v2_keys(&state, &public_key)).unwrap_err().to_string(),
        "(signedPublicKey): expected a signed object of namespace 1 (public key) | received: integer 2"
    );
}

#[test]
fn v1_account_without_a_usable_private_key_still_unlocks() {
    let user_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    let account = unlock_with_user_key(user_key, &WrappedAccountKeys::default()).unwrap();
    assert_eq!(
        account.private_key().unwrap_err().to_string(),
        "(wrappedPrivateKey): expected a wrapped private key | received: null"
    );

    let user_key = SymmetricKey::aes256_cbc_hmac_from_array(&[0; 64]);
    let keys = WrappedAccountKeys {
        wrapped_private_key: Some(v1::WRAPPED_PRIVATE_KEY),
        ..Default::default()
    };
    let account = unlock_with_user_key(user_key, &keys).unwrap();
    assert_eq!(
        account.private_key().unwrap_err(),
        CryptoError::Unauthentic { what: "type 2 EncString" }
    );
}

#[test]
fn type7_master_key_wrapped_user_keys_are_refused() {
    let error =
        decrypt_user_key(&MasterKey::from_bytes([0; 32]), v2::WRAPPED_PRIVATE_KEY).unwrap_err();
    assert_eq!(
        error.to_string(),
        "(master-key-wrapped user key): expected a type 2 or legacy type 0 EncString | received: type 7"
    );
}
