// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::crypto::cbor::write;
use crate::crypto::encoding::b64_encode;
use crate::crypto::keys::RsaPrivateKey;
use crate::crypto::test_rng::ScriptedRng;
use crate::crypto::test_support::{
    TestSigningKey, encode_sign1, public_key_claim, test_private_key_der, test_public_key_spki,
};
use crate::crypto::test_vectors::{signing as upstream, v2};

/// The key id of the V2 test account's signing key, as its signed objects name it.
const V2_SIGNING_KEY_ID: &str = "e14faa66808d056522225362167e4941";

fn v2_user_key() -> SymmetricKey {
    SymmetricKey::from_bytes(&b64_decode("t", v2::USER_KEY).unwrap()).unwrap()
}

fn v2_verifying_key() -> VerifyingKey {
    VerifyingKey::from_wrapped_signing_key(&v2_user_key(), v2::WRAPPED_SIGNING_KEY).unwrap()
}

fn test_verifying_key(key: &TestSigningKey) -> VerifyingKey {
    VerifyingKey::from_signing_key_cose(&key.cose_key()).unwrap()
}

fn error_of<T: fmt::Debug>(result: Result<T, CryptoError>) -> String {
    match result {
        Ok(value) => panic!("expected an error | received: {value:?}"),
        Err(error) => error.to_string(),
    }
}

/// The SDK's V2 test account: its signing key, unwrapped with its user key, verifies both of
/// its signed objects, and the claim is on the public half of its private key.
#[test]
fn the_upstream_v2_account_signatures_verify_under_its_signing_key() {
    let verifying_key = v2_verifying_key();
    assert_eq!(verifying_key.id().to_string(), V2_SIGNING_KEY_ID);
    assert_eq!(verifying_key.to_bytes().len(), ML_DSA_44_VERIFYING_KEY_SIZE);

    let public_key =
        SignedPublicKey::parse(v2::SIGNED_PUBLIC_KEY).unwrap().verify(&verifying_key).unwrap();
    let private_key = RsaPrivateKey::from_pkcs8_der(chaveiro_core::secret::SecretBytes::new(
        test_private_key_der(),
    ))
    .unwrap();
    assert!(private_key.has_public_key(public_key.spki_der()).unwrap());

    let state =
        SignedSecurityState::parse(v2::SECURITY_STATE).unwrap().verify(&verifying_key).unwrap();
    assert_eq!(state.version(), 2);
}

/// The SDK's stand-alone security state vector, with its own published verifying key.
#[test]
fn the_upstream_security_state_verifies_under_its_published_verifying_key() {
    let verifying_key =
        VerifyingKey::from_cose_key(&b64_decode("t", upstream::VERIFYING_KEY).unwrap()).unwrap();
    let state = SignedSecurityState::parse(upstream::SECURITY_STATE)
        .unwrap()
        .verify(&verifying_key)
        .unwrap();
    assert_eq!(state.version(), 2);
}

#[test]
fn the_test_signer_writes_what_the_verifier_reads() {
    let key = TestSigningKey::new(0x11);
    let verifying_key = test_verifying_key(&key);
    assert_eq!(verifying_key.id().as_bytes(), &key.id());
    let spki = test_public_key_spki();
    let public_key =
        SignedPublicKey::parse(&key.sign_public_key(&spki)).unwrap().verify(&verifying_key);
    assert_eq!(public_key.unwrap().spki_der(), spki.as_slice());
    let state = SignedSecurityState::parse(&key.sign_security_state(7)).unwrap();
    assert_eq!(state.verify(&verifying_key).unwrap().version(), 7);

    let mut rng = ScriptedRng::new(&[]);
    let user_key = SymmetricKey::generate_xaes256_gcm(&mut rng);
    let unwrapped =
        VerifyingKey::from_wrapped_signing_key(&user_key, &key.wrapped(&user_key, &mut rng));
    assert_eq!(unwrapped.unwrap().to_bytes(), key.verifying_key_bytes());
}

/// Self-made: a forger who reuses the account's key id but holds another key.
#[test]
fn a_claim_signed_by_another_key_is_refused() {
    let account_key = TestSigningKey::new(0x11);
    let forger = TestSigningKey::with_id(0x22, account_key.id());
    let verifying_key = test_verifying_key(&account_key);
    let forged = SignedPublicKey::parse(&forger.sign_public_key(&test_public_key_spki())).unwrap();
    assert_eq!(
        error_of(forged.verify(&verifying_key)),
        "(signedPublicKey): expected a signature that verifies under the signing key | received: a signature that does not"
    );
    let forged = SignedSecurityState::parse(&forger.sign_security_state(2)).unwrap();
    assert_eq!(
        error_of(forged.verify(&verifying_key)),
        "(securityState): expected a signature that verifies under the signing key | received: a signature that does not"
    );
}

/// Upstream data: the SDK's stand-alone security state, signed by another account's key,
/// offered as the V2 test account's.
#[test]
fn an_upstream_object_of_another_signing_key_is_refused_by_key_id() {
    let state = SignedSecurityState::parse(upstream::SECURITY_STATE).unwrap();
    assert_eq!(
        error_of(state.verify(&v2_verifying_key())),
        format!(
            "(securityState): expected a signature by signing key {V2_SIGNING_KEY_ID} | received: key id 94b5f73d215545a1abfb7f5beaa27358"
        )
    );
}

#[test]
fn truncated_signatures_and_objects_are_refused() {
    let bytes = b64_decode("t", v2::SIGNED_PUBLIC_KEY).unwrap();
    let value = cbor::decode("t", &bytes).unwrap();
    let Value::Array(items) = &value else { unreachable!() };
    let [Value::Bytes(protected), _, Value::Bytes(payload), Value::Bytes(signature)] =
        items.as_slice()
    else {
        unreachable!()
    };
    let short = encode_sign1(protected, payload, &signature[..signature.len() - 1]);
    assert_eq!(
        error_of(SignedPublicKey::parse(&b64_encode(&short))),
        "(signedPublicKey): expected a 2420-byte ML-DSA-44 signature | received: byte string of 2419 bytes"
    );
    for end in 0..bytes.len() {
        let error = error_of(SignedPublicKey::parse(&b64_encode(&bytes[..end])));
        assert!(error.starts_with("(signedPublicKey): expected"), "prefix of {end} bytes: {error}");
    }
}

#[test]
fn a_changed_signature_or_payload_byte_is_refused() {
    let bytes = b64_decode("t", v2::SIGNED_PUBLIC_KEY).unwrap();
    let verifying_key = v2_verifying_key();
    // The last byte belongs to the signature; byte 60 to the payload's public key.
    for index in [bytes.len() - 1, bytes.len() - 600, 60] {
        let mut changed = bytes.clone();
        changed[index] ^= 0x01;
        let object = SignedPublicKey::parse(&b64_encode(&changed)).unwrap();
        assert_eq!(
            error_of(object.verify(&verifying_key)),
            "(signedPublicKey): expected a signature that verifies under the signing key | received: a signature that does not",
            "byte {index}"
        );
    }
}

/// The namespace is checked when parsing, and the signature covers it: relabelling a
/// signed object for the other namespace breaks its signature.
#[test]
fn namespaces_keep_the_two_objects_apart() {
    assert_eq!(
        error_of(SignedPublicKey::parse(v2::SECURITY_STATE)),
        "(signedPublicKey): expected a signed object of namespace 1 (public key) | received: integer 2"
    );
    assert_eq!(
        error_of(SignedSecurityState::parse(v2::SIGNED_PUBLIC_KEY)),
        "(securityState): expected a signed object of namespace 2 (security state) | received: integer 1"
    );

    // Array head, byte string head of 31 bytes, then the protected header, whose last byte
    // is the namespace.
    let mut relabelled = b64_decode("t", v2::SECURITY_STATE).unwrap();
    assert_eq!(&relabelled[..3], &[0x84, 0x58, 0x1f]);
    assert_eq!(relabelled[33], 0x02);
    relabelled[33] = 0x01;
    let object = SignedPublicKey::parse(&b64_encode(&relabelled)).unwrap();
    assert_eq!(
        error_of(object.verify(&v2_verifying_key())),
        "(signedPublicKey): expected a signature that verifies under the signing key | received: a signature that does not"
    );
}

/// A protected header of the given `(label, value)` integer entries plus the key id.
fn protected_with(key: &TestSigningKey, entries: &[(i64, i64)]) -> Vec<u8> {
    let mut out = Vec::new();
    write::map(&mut out, entries.len() + 1);
    for (label, value) in entries {
        write::int(&mut out, *label);
        write::int(&mut out, *value);
    }
    write::int(&mut out, 4);
    write::bytes(&mut out, &key.id());
    out
}

#[test]
fn headers_outside_the_format_are_refused_even_when_signed() {
    let key = TestSigningKey::new(0x11);
    let payload = public_key_claim(&test_public_key_spki());
    let cases: &[(&[(i64, i64)], &str)] = &[
        (
            &[(1, -48), (3, 42), (-80_000, 1)],
            "(signedPublicKey): expected content type 60 (CBOR) | received: integer 42",
        ),
        (
            &[(1, -48), (-80_000, 1)],
            "(signedPublicKey): expected content type 60 (CBOR) | received: nothing",
        ),
        (
            &[(1, -8), (3, 60), (-80_000, 1)],
            "(signedPublicKey): expected alg -48 (ML-DSA-44) | received: integer -8",
        ),
        (
            &[(1, -48), (2, 1), (3, 60), (-80_000, 1)],
            "(signedPublicKey): expected no critical headers | received: a crit header (label 2)",
        ),
        (
            &[(1, -48), (3, 60), (5, 0), (-80_000, 1)],
            "(signedPublicKey): expected protected header labels 1, 3, 4 and -80000 only | received: label integer 5",
        ),
        (
            &[(1, -48), (3, 60)],
            "(signedPublicKey): expected a signed object of namespace 1 (public key) | received: no namespace",
        ),
        (
            &[(1, -48), (3, 60), (-80_000, -1)],
            "(signedPublicKey): expected a signed object of namespace 1 (public key) | received: integer -1",
        ),
    ];
    for (entries, expected) in cases {
        let protected = protected_with(&key, entries);
        let signature = key.signature(&protected, &payload);
        let object = encode_sign1(&protected, &payload, &signature);
        assert_eq!(error_of(SignedPublicKey::parse(&b64_encode(&object))), *expected);
    }
}

#[test]
fn envelopes_outside_the_format_are_refused() {
    let key = TestSigningKey::new(0x11);
    let payload = public_key_claim(&test_public_key_spki());
    let protected = key.protected_header(1);
    let signature = key.signature(&protected, &payload);
    let good = encode_sign1(&protected, &payload, &signature);

    let mut unprotected_kid = Vec::new();
    write::array(&mut unprotected_kid, 4);
    write::bytes(&mut unprotected_kid, &protected);
    write::map(&mut unprotected_kid, 1);
    write::int(&mut unprotected_kid, 4);
    write::bytes(&mut unprotected_kid, &key.id());
    write::bytes(&mut unprotected_kid, &payload);
    write::bytes(&mut unprotected_kid, &signature);

    let mut detached = Vec::new();
    write::array(&mut detached, 4);
    write::bytes(&mut detached, &protected);
    write::map(&mut detached, 0);
    detached.push(0xf6);
    write::bytes(&mut detached, &signature);

    let mut tagged = vec![0xd2];
    tagged.extend_from_slice(&good);
    let mut trailing = good.clone();
    trailing.push(0x00);

    let cases: Vec<(Vec<u8>, &str)> = vec![
        (
            unprotected_kid,
            "(signedPublicKey): expected an empty unprotected header | received: map of 1 entries",
        ),
        (detached, "(signedPublicKey): expected an embedded payload byte string | received: null"),
        (tagged, "(signedPublicKey): expected an untagged item | received: tag 18 at byte 1"),
        (trailing, "(signedPublicKey): expected a single CBOR item | received: 1 trailing bytes"),
    ];
    for (object, expected) in cases {
        assert_eq!(error_of(SignedPublicKey::parse(&b64_encode(&object))), expected);
    }
    SignedPublicKey::parse(&b64_encode(&good)).unwrap();
}

#[test]
fn claims_this_crate_cannot_use_are_refused_after_verification() {
    let key = TestSigningKey::new(0x11);
    let verifying_key = test_verifying_key(&key);
    let claim = |algorithm: i64, content_format: i64, public_key: &[u8]| {
        let mut out = Vec::new();
        write::map(&mut out, 3);
        write::text(&mut out, "algorithm");
        write::int(&mut out, algorithm);
        write::text(&mut out, "contentFormat");
        write::int(&mut out, content_format);
        write::text(&mut out, "publicKey");
        write::bytes(&mut out, public_key);
        out
    };
    let spki = test_public_key_spki();
    let cases = [
        (
            claim(1, 0, &spki),
            "(signedPublicKey claim): expected algorithm 0 (RSA-OAEP-SHA1) | received: integer 1",
        ),
        (
            claim(0, 1, &spki),
            "(signedPublicKey claim): expected content format 0 (SPKI) | received: integer 1",
        ),
    ];
    for (payload, expected) in cases {
        let object = SignedPublicKey::parse(&b64_encode(&key.sign_raw(1, &payload))).unwrap();
        assert_eq!(error_of(object.verify(&verifying_key)), expected);
    }
    let object = SignedPublicKey::parse(&b64_encode(&key.sign_raw(1, &claim(0, 0, &[0x30, 0x00]))));
    assert!(error_of(object.unwrap().verify(&verifying_key)).starts_with(
        "(signedPublicKey claim): expected SPKI DER of an RSA public key | received:"
    ),);

    let mut negative = Vec::new();
    write::map(&mut negative, 1);
    write::text(&mut negative, "version");
    write::int(&mut negative, -1);
    let object = SignedSecurityState::parse(&b64_encode(&key.sign_raw(2, &negative))).unwrap();
    assert_eq!(
        error_of(object.verify(&verifying_key)),
        "(securityState payload): expected an unsigned version | received: -1"
    );
}

#[test]
fn signing_keys_must_be_consistent_ml_dsa_44_keys() {
    let key = TestSigningKey::new(0x11);
    let other = TestSigningKey::new(0x22);
    // The SDK's signing key COSE_Key with the verifying key of another seed.
    let mut mismatched = key.cose_key();
    let stored = key.verifying_key_bytes();
    let start = mismatched.windows(stored.len()).position(|window| window == stored).unwrap();
    mismatched[start..start + stored.len()].copy_from_slice(&other.verifying_key_bytes());
    assert_eq!(
        error_of(VerifyingKey::from_signing_key_cose(&mismatched)),
        "(signing key): expected a verifying key (label -1) derived from the seed (label -2) | received: another verifying key"
    );

    // A verifying key COSE_Key is not a signing key, and a signing key is not published.
    let public_only =
        VerifyingKey::from_signing_key_cose(&b64_decode("t", upstream::VERIFYING_KEY).unwrap());
    assert_eq!(
        error_of(public_only),
        "(signing key): expected key_ops allowing sign (1) | received: array of 1 items"
    );
    assert_eq!(
        error_of(VerifyingKey::from_cose_key(&key.cose_key())),
        "(verifying key): expected key_ops allowing verify (2) | received: array of 1 items"
    );

    // The SDK's Ed25519 verifying key, which it no longer accepts either.
    let ed25519: &[u8] = &[
        166, 1, 1, 2, 80, 55, 131, 40, 191, 230, 137, 76, 182, 184, 139, 94, 152, 45, 63, 13, 71,
        3, 39, 4, 129, 2, 32, 6, 33, 88, 32, 93, 213, 35, 177, 81, 219, 226, 241, 147, 140, 238,
        32, 34, 183, 213, 107, 227, 92, 75, 84, 208, 47, 198, 80, 18, 188, 172, 145, 184, 154, 26,
        170,
    ];
    assert_eq!(
        error_of(VerifyingKey::from_cose_key(ed25519)),
        "(verifying key): expected key type 7 (AKP) | received: integer 1"
    );
}

#[test]
fn a_signing_key_under_another_user_key_or_of_another_type_is_named() {
    let mut rng = ScriptedRng::new(&[]);
    let other_user_key = SymmetricKey::generate_xaes256_gcm(&mut rng);
    let error =
        error_of(VerifyingKey::from_wrapped_signing_key(&other_user_key, v2::WRAPPED_SIGNING_KEY));
    assert!(
        error.starts_with(
            "(signatureKeyPair.wrappedSigningKey): expected key b16642850e9a7bd0fe6658f98e8dfdf1 | received: key "
        ),
        "{error}"
    );
    // The same key id with other key bytes gets as far as the tag.
    let user_key = v2_user_key();
    let mut forged_bytes = user_key.cose_key_bytes().unwrap().to_vec();
    let last = forged_bytes.len() - 1;
    forged_bytes[last] ^= 0x01;
    let same_id_other_key = SymmetricKey::from_cose_key(&forged_bytes).unwrap();
    assert_eq!(
        error_of(VerifyingKey::from_wrapped_signing_key(
            &same_id_other_key,
            v2::WRAPPED_SIGNING_KEY
        )),
        "(signatureKeyPair.wrappedSigningKey): expected data that verifies under the key | received: a MAC or tag mismatch"
    );
    assert_eq!(
        error_of(VerifyingKey::from_wrapped_signing_key(&v2_user_key(), v2::WRAPPED_PRIVATE_KEY)),
        "(signatureKeyPair.wrappedSigningKey): expected content type 101 (COSE_Key) | received: Some(Pkcs8PrivateKey)"
    );
}

#[test]
fn sig_structure_matches_the_layout() {
    assert_eq!(
        sig_structure(&[0xa1, 0x01, 0x26], &[0x61]),
        [
            0x84, 0x6a, b'S', b'i', b'g', b'n', b'a', b't', b'u', b'r', b'e', b'1', 0x43, 0xa1,
            0x01, 0x26, 0x40, 0x41, 0x61
        ]
    );
    assert_eq!(SigningNamespace::PublicKey.value(), 1);
    assert_eq!(SigningNamespace::SecurityState.value(), 2);
}

#[test]
fn debug_output_shows_no_payload() {
    let signed = SignedPublicKey::parse(v2::SIGNED_PUBLIC_KEY).unwrap();
    let text = format!("{signed:?} {:?}", v2_verifying_key());
    assert!(text.starts_with("SignedPublicKey(<unverified, "), "{text}");
    assert!(text.contains("VerifyingKey(ML-DSA-44, e14faa66"), "{text}");
    assert!(!text.contains("MIIB"), "{text}");
}
