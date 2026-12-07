// SPDX-License-Identifier: GPL-3.0-or-later

//! Producing a signature from an unlocked key.

use std::fmt;

use chaveiro_core::secret::SecretBytes;
use chaveiro_ssh_parse::SignFlags;
use signature::Signer;
use ssh_key::private::KeypairData;
use ssh_key::{HashAlg, PrivateKey, Signature};

/// Why no signature was produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError {
    /// An RSA request with neither SHA-2 flag asks for a SHA-1 `ssh-rsa` signature, which
    /// is never made.
    Sha1Refused,
    /// The retained key material does not decode. This is a bug or memory corruption, not
    /// something a client can cause.
    CorruptKey(String),
    /// The signing operation itself failed.
    Failed(String),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha1Refused => f.write_str(
                "(sign flags): expected rsa-sha2-256 or rsa-sha2-512 | received: neither (SHA-1 ssh-rsa is refused)",
            ),
            Self::CorruptKey(reason) => {
                write!(f, "(key material): expected an OpenSSH private key | received: {reason}")
            }
            Self::Failed(reason) => write!(f, "(signature): expected a signature | received: {reason}"),
        }
    }
}

impl std::error::Error for SignError {}

/// Signs `data` with the key in `material` (OpenSSH binary encoding) and returns the
/// signature in SSH wire encoding.
///
/// The key is parsed for this one call and wiped when it returns, so the only long-lived
/// copy of the private key is the caller's `material`.
///
/// For RSA the hash follows the request flags, SHA-256 winning when both are set, as in
/// OpenSSH. The other algorithms have one signature form each and ignore the flags.
pub fn sign(material: &SecretBytes, data: &[u8], flags: SignFlags) -> Result<Vec<u8>, SignError> {
    let private_key = PrivateKey::from_bytes(material.expose())
        .map_err(|error| SignError::CorruptKey(error.to_string()))?;
    let signature: Signature = match private_key.key_data() {
        KeypairData::Rsa(keypair) => {
            let hash = if flags.rsa_sha2_256() {
                HashAlg::Sha256
            } else if flags.rsa_sha2_512() {
                HashAlg::Sha512
            } else {
                return Err(SignError::Sha1Refused);
            };
            (keypair, Some(hash)).try_sign(data)
        }
        other => other.try_sign(data),
    }
    .map_err(|error| SignError::Failed(error.to_string()))?;
    Vec::try_from(signature).map_err(|error| SignError::Failed(error.to_string()))
}

/// True when `key_blob` is an RSA public key, which is the only kind whose requests need
/// their flags checked before the user is asked anything.
#[must_use]
pub fn is_rsa_key_blob(key_blob: &[u8]) -> bool {
    chaveiro_ssh_parse::key_blob_algorithm(key_blob).is_ok_and(|algorithm| algorithm == "ssh-rsa")
}

#[cfg(test)]
mod tests {
    use signature::Verifier;
    use ssh_key::PublicKey;

    use super::*;
    use crate::key::tests::{FixtureKey, PASSPHRASE, fixture_public_blob};
    use crate::key::{FileKeySource, KeySource};

    fn unlocked(name: &str) -> (SecretBytes, PublicKey) {
        let fixture = FixtureKey::new(name);
        let (source, public) = FileKeySource::open(&fixture.path, false).unwrap();
        (source.unlock(Some(PASSPHRASE)).unwrap(), PublicKey::from_bytes(&public.blob).unwrap())
    }

    fn verified_algorithm(public_key: &PublicKey, data: &[u8], signature_blob: &[u8]) -> String {
        let signature = Signature::try_from(signature_blob).unwrap();
        public_key.key_data().verify(data, &signature).unwrap();
        signature.algorithm().to_string()
    }

    #[test]
    fn signs_with_every_non_rsa_algorithm_ignoring_flags() {
        for (name, algorithm) in [
            ("id_ed25519", "ssh-ed25519"),
            ("id_ecdsa_p256", "ecdsa-sha2-nistp256"),
            ("id_ecdsa_p384", "ecdsa-sha2-nistp384"),
            ("id_ecdsa_p521", "ecdsa-sha2-nistp521"),
        ] {
            let (material, public_key) = unlocked(name);
            for flags in [SignFlags(0), SignFlags(2), SignFlags(4)] {
                let signature = sign(&material, b"payload", flags).unwrap();
                assert_eq!(verified_algorithm(&public_key, b"payload", &signature), algorithm);
            }
        }
    }

    #[test]
    fn rsa_honors_the_hash_flags() {
        let (material, public_key) = unlocked("id_rsa");
        let sha256 = sign(&material, b"payload", SignFlags(2)).unwrap();
        assert_eq!(verified_algorithm(&public_key, b"payload", &sha256), "rsa-sha2-256");
        let sha512 = sign(&material, b"payload", SignFlags(4)).unwrap();
        assert_eq!(verified_algorithm(&public_key, b"payload", &sha512), "rsa-sha2-512");
        // Both flags: SHA-256 wins, as in OpenSSH's agent.
        let both = sign(&material, b"payload", SignFlags(6)).unwrap();
        assert_eq!(verified_algorithm(&public_key, b"payload", &both), "rsa-sha2-256");
    }

    #[test]
    fn rsa_without_a_sha2_flag_is_refused() {
        let (material, _) = unlocked("id_rsa");
        let error = sign(&material, b"payload", SignFlags(0)).unwrap_err();
        assert_eq!(error, SignError::Sha1Refused);
        assert_eq!(
            error.to_string(),
            "(sign flags): expected rsa-sha2-256 or rsa-sha2-512 | received: neither (SHA-1 ssh-rsa is refused)"
        );
    }

    #[test]
    fn a_signature_does_not_verify_for_other_data() {
        let (material, public_key) = unlocked("id_ed25519");
        let signature_blob = sign(&material, b"payload", SignFlags(0)).unwrap();
        let signature = Signature::try_from(signature_blob.as_slice()).unwrap();
        assert!(public_key.key_data().verify(b"other", &signature).is_err());
    }

    #[test]
    fn corrupt_material_is_an_error_not_a_panic() {
        let error = sign(&SecretBytes::new(vec![1, 2, 3]), b"payload", SignFlags(0)).unwrap_err();
        assert!(matches!(error, SignError::CorruptKey(_)), "received: {error:?}");
    }

    #[test]
    fn detects_rsa_key_blobs() {
        assert!(is_rsa_key_blob(&fixture_public_blob("id_rsa")));
        assert!(!is_rsa_key_blob(&fixture_public_blob("id_ed25519")));
        assert!(!is_rsa_key_blob(b"garbage"));
    }
}
