// SPDX-License-Identifier: GPL-3.0-or-later

//! Master key derivation, the server authentication hash and the stretched master key.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::CryptoError;
use super::encoding::b64_encode_secret;
use super::keys::SymmetricKey;

/// PBKDF2 iteration count below which [`Kdf::is_below_recommended`] warns.
pub const PBKDF2_RECOMMENDED_ITERATIONS: u32 = 600_000;

// Lower bounds are the reference client's: below them derivation fails, and a prelogin
// that offers less is refused before anything is derived or sent. Upper bounds are ours,
// not the reference's: they stop a hostile server from making the client spend minutes or
// gigabytes, and leave wide room above the defaults (600000; t=6, 32 MiB, p=4).

/// Fewest PBKDF2-SHA256 iterations accepted.
pub const PBKDF2_MIN_ITERATIONS: u32 = 5_000;
const PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;
/// Fewest Argon2id passes accepted.
pub const ARGON2_MIN_ITERATIONS: u32 = 2;
const ARGON2_MAX_ITERATIONS: u32 = 10;
/// Least Argon2id memory accepted, in MiB.
pub const ARGON2_MIN_MEMORY_MIB: u32 = 16;
const ARGON2_MAX_MEMORY_MIB: u32 = 1024;
/// Fewest Argon2id lanes accepted.
pub const ARGON2_MIN_PARALLELISM: u32 = 1;
const ARGON2_MAX_PARALLELISM: u32 = 16;

/// A KDF parameter below the accepted minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfShortfall {
    /// The parameter, such as `PBKDF2 iterations`.
    pub what: &'static str,
    /// The value offered.
    pub offered: u32,
    /// The least value accepted.
    pub minimum: u32,
}

impl fmt::Display for KdfShortfall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "({}): expected at least {} | received: {}",
            self.what, self.minimum, self.offered
        )
    }
}

/// How a KDF offer compares with the settings a client already knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfComparison {
    /// The same settings.
    Same,
    /// The same algorithm, at least as costly in every parameter and more costly in one.
    Stronger,
    /// The same algorithm, cheaper in some parameter.
    Weaker,
    /// Another algorithm. PBKDF2 iterations and Argon2id passes, memory and lanes have no
    /// common measure, so neither is called stronger.
    DifferentAlgorithm,
}

/// Validated KDF settings of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kdf {
    /// `kdfType` 0: PBKDF2-HMAC-SHA256.
    Pbkdf2 {
        /// Iteration count.
        iterations: u32,
    },
    /// `kdfType` 1: Argon2id version 0x13.
    Argon2id {
        /// Passes over memory (`t`).
        iterations: u32,
        /// Memory in MiB, as on the wire.
        memory_mib: u32,
        /// Lanes (`p`).
        parallelism: u32,
    },
}

impl Kdf {
    /// Reads the wire fields `kdfType`, `iterations`, `memory` and `parallelism`.
    /// `memory` and `parallelism` are ignored for PBKDF2, where the server sends null.
    ///
    /// # Errors
    /// [`CryptoError::Unsupported`] for an unknown `kdfType`; [`CryptoError::InvalidKdf`] when
    /// a parameter is missing or out of range.
    pub fn from_wire(
        kdf_type: i64,
        iterations: u32,
        memory: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Self, CryptoError> {
        let kdf = Self::parse_wire(kdf_type, iterations, memory, parallelism)?;
        kdf.validate()?;
        Ok(kdf)
    }

    /// Reads the wire fields like [`Kdf::from_wire`] without checking any range, so the
    /// caller can tell a value below the minimum from one above the maximum.
    pub(crate) fn parse_wire(
        kdf_type: i64,
        iterations: u32,
        memory: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Self, CryptoError> {
        Ok(match kdf_type {
            0 => Kdf::Pbkdf2 { iterations },
            1 => Kdf::Argon2id {
                iterations,
                memory_mib: memory.ok_or_else(|| missing("kdf memory"))?,
                parallelism: parallelism.ok_or_else(|| missing("kdf parallelism"))?,
            },
            other => {
                return Err(CryptoError::unsupported(
                    "kdfType",
                    "0 (PBKDF2) | 1 (Argon2id)",
                    other.to_string(),
                ));
            }
        })
    }

    /// The first parameter below the accepted minimum, if any.
    #[must_use]
    pub fn shortfall(&self) -> Option<KdfShortfall> {
        let short = |what, offered, minimum| {
            (offered < minimum).then_some(KdfShortfall { what, offered, minimum })
        };
        match *self {
            Kdf::Pbkdf2 { iterations } => {
                short("PBKDF2 iterations", iterations, PBKDF2_MIN_ITERATIONS)
            }
            Kdf::Argon2id { iterations, memory_mib, parallelism } => {
                short("Argon2id iterations", iterations, ARGON2_MIN_ITERATIONS)
                    .or_else(|| short("Argon2id memory MiB", memory_mib, ARGON2_MIN_MEMORY_MIB))
                    .or_else(|| short("Argon2id parallelism", parallelism, ARGON2_MIN_PARALLELISM))
            }
        }
    }

    /// Compares `self`, as offered now, with `known`, the settings seen before.
    #[must_use]
    pub fn compare_with(&self, known: &Kdf) -> KdfComparison {
        use std::cmp::Ordering::{Equal, Less};
        // Every parameter compared one to one, within one algorithm.
        let orders: Vec<std::cmp::Ordering> = match (*self, *known) {
            (Kdf::Pbkdf2 { iterations: now }, Kdf::Pbkdf2 { iterations: before }) => {
                vec![now.cmp(&before)]
            }
            (
                Kdf::Argon2id { iterations, memory_mib, parallelism },
                Kdf::Argon2id {
                    iterations: iterations_before,
                    memory_mib: memory_before,
                    parallelism: parallelism_before,
                },
            ) => vec![
                iterations.cmp(&iterations_before),
                memory_mib.cmp(&memory_before),
                parallelism.cmp(&parallelism_before),
            ],
            (Kdf::Argon2id { .. }, Kdf::Pbkdf2 { .. })
            | (Kdf::Pbkdf2 { .. }, Kdf::Argon2id { .. }) => {
                return KdfComparison::DifferentAlgorithm;
            }
        };
        if orders.contains(&Less) {
            KdfComparison::Weaker
        } else if orders.iter().all(|order| *order == Equal) {
            KdfComparison::Same
        } else {
            KdfComparison::Stronger
        }
    }

    /// Checks every parameter against the accepted range.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKdf`] naming the first parameter out of range.
    pub fn validate(&self) -> Result<(), CryptoError> {
        match *self {
            Kdf::Pbkdf2 { iterations } => check_range(
                "PBKDF2 iterations",
                "5000 to 2000000",
                iterations,
                PBKDF2_MIN_ITERATIONS,
                PBKDF2_MAX_ITERATIONS,
            ),
            Kdf::Argon2id { iterations, memory_mib, parallelism } => {
                check_range(
                    "Argon2id iterations",
                    "2 to 10",
                    iterations,
                    ARGON2_MIN_ITERATIONS,
                    ARGON2_MAX_ITERATIONS,
                )?;
                check_range(
                    "Argon2id memory",
                    "16 to 1024 MiB",
                    memory_mib,
                    ARGON2_MIN_MEMORY_MIB,
                    ARGON2_MAX_MEMORY_MIB,
                )?;
                check_range(
                    "Argon2id parallelism",
                    "1 to 16",
                    parallelism,
                    ARGON2_MIN_PARALLELISM,
                    ARGON2_MAX_PARALLELISM,
                )
            }
        }
    }

    /// True for PBKDF2 under [`PBKDF2_RECOMMENDED_ITERATIONS`]. The account still unlocks;
    /// the caller should suggest raising the count.
    #[must_use]
    pub fn is_below_recommended(&self) -> bool {
        matches!(*self, Kdf::Pbkdf2 { iterations } if iterations < PBKDF2_RECOMMENDED_ITERATIONS)
    }
}

impl fmt::Display for Kdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Kdf::Pbkdf2 { iterations } => write!(f, "PBKDF2-SHA256 with {iterations} iterations"),
            Kdf::Argon2id { iterations, memory_mib, parallelism } => write!(
                f,
                "Argon2id with {iterations} iterations, {memory_mib} MiB and parallelism {parallelism}"
            ),
        }
    }
}

fn missing(what: &'static str) -> CryptoError {
    CryptoError::InvalidKdf { what, expected: "a number for Argon2id", received: "null".to_owned() }
}

fn check_range(
    what: &'static str,
    expected: &'static str,
    value: u32,
    low: u32,
    high: u32,
) -> Result<(), CryptoError> {
    if (low..=high).contains(&value) {
        Ok(())
    } else {
        Err(CryptoError::InvalidKdf { what, expected, received: value.to_string() })
    }
}

/// The 32-byte key derived from the master password. Wiped on drop; `Debug` is redacted.
pub struct MasterKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl MasterKey {
    /// Derives the master key. `salt` is the server's salt, or the account email when the
    /// server sends none; it is trimmed and lowercased here. The password is used as typed.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKdf`] when `kdf` is out of range.
    pub fn derive(password: &str, salt: &str, kdf: &Kdf) -> Result<Self, CryptoError> {
        kdf.validate()?;
        let salt = salt.trim().to_lowercase();
        let mut bytes = Zeroizing::new([0u8; 32]);
        match *kdf {
            Kdf::Pbkdf2 { iterations } => {
                pbkdf2::pbkdf2_hmac::<Sha256>(
                    password.as_bytes(),
                    salt.as_bytes(),
                    iterations,
                    bytes.as_mut_slice(),
                );
            }
            Kdf::Argon2id { iterations, memory_mib, parallelism } => {
                // Argon2 takes the SHA-256 of the salt, and memory in KiB.
                let salt_digest: [u8; 32] = Sha256::digest(salt.as_bytes()).into();
                let params = Params::new(memory_mib * 1024, iterations, parallelism, Some(32))
                    .map_err(|error| CryptoError::InvalidKdf {
                        what: "Argon2id parameters",
                        expected: "parameters the Argon2 implementation accepts",
                        received: error.to_string(),
                    })?;
                Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                    .hash_password_into(password.as_bytes(), &salt_digest, bytes.as_mut_slice())
                    .map_err(|error| CryptoError::InvalidKdf {
                        what: "Argon2id input",
                        expected: "a password and salt Argon2 accepts",
                        received: error.to_string(),
                    })?;
            }
        }
        Ok(Self { bytes })
    }

    /// Wraps 32 raw bytes, for tests and for callers that cached a derived key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let mut bytes = bytes;
        let key = Self { bytes: Zeroizing::new(bytes) };
        zeroize::Zeroize::zeroize(&mut bytes);
        key
    }

    /// The raw key bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// The hash the server checks at login: `b64(PBKDF2-SHA256(masterKey, password, 1))`.
    /// It is the same whatever the account KDF. The hash is a login credential, so it comes
    /// back in a buffer that is wiped on drop.
    #[must_use]
    pub fn server_password_hash(&self, password: &str) -> Zeroizing<String> {
        self.password_hash(password, 1)
    }

    /// The hash a client keeps to check the password offline (2 iterations).
    #[must_use]
    pub fn local_password_hash(&self, password: &str) -> Zeroizing<String> {
        self.password_hash(password, 2)
    }

    fn password_hash(&self, password: &str, iterations: u32) -> Zeroizing<String> {
        let mut hash = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<Sha256>(
            self.bytes.as_slice(),
            password.as_bytes(),
            iterations,
            hash.as_mut_slice(),
        );
        b64_encode_secret(hash.as_slice())
    }

    /// The 64-byte stretched master key: HKDF-Expand-SHA256 with the master key as PRK and
    /// info `enc` and `mac`, no extract step.
    #[must_use]
    pub fn stretch(&self) -> SymmetricKey {
        let mut stretched = Zeroizing::new([0u8; 64]);
        // A 32-byte PRK equals the SHA-256 output size, and 32-byte outputs are far below
        // the HKDF limit, so neither call can fail; errors leave zeros that fail the MAC.
        if let Ok(hkdf) = Hkdf::<Sha256>::from_prk(self.bytes.as_slice()) {
            let (enc, mac) = stretched.split_at_mut(32);
            let _ = hkdf.expand(b"enc", enc);
            let _ = hkdf.expand(b"mac", mac);
        }
        SymmetricKey::aes256_cbc_hmac_from_array(&stretched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Inputs and expected bytes from the reference client's KDF tests.
    const PASSWORD: &str = "67t9b5g67$%Dh89n";
    const PBKDF2_10000: [u8; 32] = [
        31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69, 167,
        254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
    ];

    #[test]
    fn pbkdf2_matches_the_reference_vector() {
        let key =
            MasterKey::derive(PASSWORD, "test_key", &Kdf::Pbkdf2 { iterations: 10_000 }).unwrap();
        assert_eq!(key.expose(), &PBKDF2_10000);
    }

    #[test]
    fn argon2id_hashes_the_salt_and_reads_memory_in_mib() {
        let kdf = Kdf::Argon2id { iterations: 4, memory_mib: 32, parallelism: 2 };
        let key = MasterKey::derive(PASSWORD, "test_key", &kdf).unwrap();
        assert_eq!(
            key.expose(),
            &[
                207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240, 20, 147,
                237, 47, 246, 150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242
            ]
        );
    }

    #[test]
    fn salt_is_trimmed_and_lowercased() {
        // Reference vector: the three spellings give one server hash.
        let kdf = Kdf::Pbkdf2 { iterations: 100_000 };
        for salt in ["test@bitwarden.com", "TEST@bitwarden.com", " test@bitwarden.com"] {
            let key = MasterKey::derive("asdfasdf", salt, &kdf).unwrap();
            assert_eq!(
                key.server_password_hash("asdfasdf").as_str(),
                "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=",
                "salt {salt:?}"
            );
        }
    }

    #[test]
    fn server_hash_uses_pbkdf2_for_argon2id_accounts_too() {
        let kdf = Kdf::Argon2id { iterations: 4, memory_mib: 32, parallelism: 2 };
        let key = MasterKey::derive("asdfasdf", "test_salt", &kdf).unwrap();
        assert_eq!(
            key.server_password_hash("asdfasdf").as_str(),
            "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ="
        );
        assert_ne!(key.local_password_hash("asdfasdf"), key.server_password_hash("asdfasdf"));
    }

    /// Regression: the hashes were plain `String`s, left in freed memory after use. They
    /// must arrive in zeroizing buffers sized exactly, so building them never reallocated.
    #[test]
    fn password_hashes_are_wiped_and_never_reallocated() {
        let key = MasterKey::from_bytes([7; 32]);
        for hash in [key.server_password_hash("pw"), key.local_password_hash("pw")] {
            let hash: Zeroizing<String> = hash;
            assert_eq!(hash.len(), 44, "expected 44 base64 characters | received: {}", hash.len());
            assert_eq!(
                hash.capacity(),
                hash.len(),
                "expected an exactly sized buffer | received: capacity {}",
                hash.capacity()
            );
        }
    }

    #[test]
    fn stretch_is_hkdf_expand_without_extract() {
        let stretched = MasterKey::from_bytes(PBKDF2_10000).stretch();
        let bytes = stretched.expose_for_tests();
        assert_eq!(
            &bytes[..32],
            &[
                111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142,
                134, 120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96
            ]
        );
        assert_eq!(
            &bytes[32..],
            &[
                221, 127, 206, 234, 101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127,
                166, 209, 247, 194, 87, 232, 26, 48, 85, 193, 249, 179, 155
            ]
        );
    }

    #[test]
    fn wire_numbers_parse_and_validate() {
        assert_eq!(
            Kdf::from_wire(0, 600_000, None, None).unwrap(),
            Kdf::Pbkdf2 { iterations: 600_000 }
        );
        assert_eq!(
            Kdf::from_wire(1, 3, Some(64), Some(4)).unwrap(),
            Kdf::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 }
        );
        /// kdfType, iterations, memory, parallelism, expected error.
        type Case = (i64, u32, Option<u32>, Option<u32>, &'static str);
        let cases: &[Case] = &[
            (2, 1, None, None, "(kdfType): expected 0 (PBKDF2) | 1 (Argon2id) | received: 2"),
            (
                0,
                4_999,
                None,
                None,
                "(PBKDF2 iterations): expected 5000 to 2000000 | received: 4999",
            ),
            (
                0,
                2_000_001,
                None,
                None,
                "(PBKDF2 iterations): expected 5000 to 2000000 | received: 2000001",
            ),
            (1, 1, Some(64), Some(4), "(Argon2id iterations): expected 2 to 10 | received: 1"),
            (1, 3, Some(15), Some(4), "(Argon2id memory): expected 16 to 1024 MiB | received: 15"),
            (
                1,
                3,
                Some(4096),
                Some(4),
                "(Argon2id memory): expected 16 to 1024 MiB | received: 4096",
            ),
            (1, 3, Some(64), Some(0), "(Argon2id parallelism): expected 1 to 16 | received: 0"),
            (1, 3, None, Some(4), "(kdf memory): expected a number for Argon2id | received: null"),
        ];
        for (kind, iterations, memory, parallelism, expected) in cases {
            let error = Kdf::from_wire(*kind, *iterations, *memory, *parallelism).unwrap_err();
            assert_eq!(error.to_string(), *expected);
        }
    }

    #[test]
    fn shortfall_names_the_first_parameter_below_the_minimum() {
        let argon = |iterations, memory_mib, parallelism| Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        };
        assert_eq!(Kdf::Pbkdf2 { iterations: 5000 }.shortfall(), None);
        assert_eq!(argon(2, 16, 1).shortfall(), None);
        let cases = [
            (
                Kdf::Pbkdf2 { iterations: 1000 },
                "(PBKDF2 iterations): expected at least 5000 | received: 1000",
            ),
            (argon(1, 64, 4), "(Argon2id iterations): expected at least 2 | received: 1"),
            (argon(3, 8, 4), "(Argon2id memory MiB): expected at least 16 | received: 8"),
            (argon(3, 64, 0), "(Argon2id parallelism): expected at least 1 | received: 0"),
        ];
        for (kdf, expected) in cases {
            let shortfall = kdf.shortfall().map(|shortfall| shortfall.to_string());
            assert_eq!(shortfall.as_deref(), Some(expected), "{kdf}");
        }
    }

    #[test]
    fn comparison_orders_every_parameter_within_one_algorithm() {
        let pbkdf2 = |iterations| Kdf::Pbkdf2 { iterations };
        let argon = |iterations, memory_mib, parallelism| Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        };
        let cases = [
            (pbkdf2(600_000), pbkdf2(600_000), KdfComparison::Same),
            (pbkdf2(700_000), pbkdf2(600_000), KdfComparison::Stronger),
            (pbkdf2(5_000), pbkdf2(600_000), KdfComparison::Weaker),
            (argon(3, 64, 4), argon(3, 64, 4), KdfComparison::Same),
            (argon(4, 64, 4), argon(3, 64, 4), KdfComparison::Stronger),
            (argon(4, 32, 4), argon(3, 64, 4), KdfComparison::Weaker),
            (argon(3, 64, 1), argon(3, 64, 4), KdfComparison::Weaker),
        ];
        for (offered, known, expected) in cases {
            assert_eq!(offered.compare_with(&known), expected, "offered {offered} | known {known}");
        }
    }

    /// Regression: Argon2id counted as stronger than any PBKDF2, so a sync could switch
    /// a strong PBKDF2 account to the cheapest Argon2id without consent.
    #[test]
    fn a_change_of_algorithm_is_neither_stronger_nor_weaker() {
        let cheapest_argon = Kdf::Argon2id { iterations: 2, memory_mib: 16, parallelism: 1 };
        let strong_pbkdf2 = Kdf::Pbkdf2 { iterations: 2_000_000 };
        for (offered, known) in [(cheapest_argon, strong_pbkdf2), (strong_pbkdf2, cheapest_argon)] {
            assert_eq!(
                offered.compare_with(&known),
                KdfComparison::DifferentAlgorithm,
                "offered {offered} | known {known}"
            );
        }
    }

    #[test]
    fn display_names_the_algorithm_and_its_parameters() {
        assert_eq!(
            Kdf::Pbkdf2 { iterations: 5000 }.to_string(),
            "PBKDF2-SHA256 with 5000 iterations"
        );
        assert_eq!(
            Kdf::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 }.to_string(),
            "Argon2id with 3 iterations, 64 MiB and parallelism 4"
        );
    }

    #[test]
    fn warns_only_for_weak_pbkdf2() {
        assert!(Kdf::Pbkdf2 { iterations: 100_000 }.is_below_recommended());
        assert!(!Kdf::Pbkdf2 { iterations: 600_000 }.is_below_recommended());
        assert!(
            !Kdf::Argon2id { iterations: 3, memory_mib: 64, parallelism: 4 }.is_below_recommended()
        );
    }

    #[test]
    fn debug_is_redacted() {
        assert_eq!(format!("{:?}", MasterKey::from_bytes([7; 32])), "MasterKey(<redacted>)");
    }
}
