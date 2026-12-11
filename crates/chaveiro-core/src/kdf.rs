// SPDX-License-Identifier: GPL-3.0-or-later

//! What a key derivation costs, and which costs a vault source accepts.
//!
//! Every source derives a key from what the user types, with settings somebody else chose:
//! a server names them before anything authenticates it, a database file carries them in
//! its header. Settings that are too cheap make the password cheap to guess; settings that
//! are too costly make the daemon spend minutes or gigabytes for whoever wrote them. Both
//! ends are decided here, once, so every source refuses and warns by the same rule.
//!
//! Nothing here derives a key: a source turns its own settings into a [`KdfCost`] and asks.

use std::cmp::Ordering;
use std::fmt;

/// The Argon2 variants a vault source derives with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Variant {
    /// Argon2d: data-dependent, what KeePass used first.
    D,
    /// Argon2id: the hybrid, what Bitwarden and newer KeePass clients use.
    Id,
}

impl Argon2Variant {
    const fn names(self) -> Argon2Names {
        match self {
            Self::D => Argon2Names {
                algorithm: "Argon2d",
                iterations: "Argon2d iterations",
                memory: "Argon2d memory",
                memory_mib: "Argon2d memory MiB",
                parallelism: "Argon2d parallelism",
                work: "Argon2d memory times iterations",
            },
            Self::Id => Argon2Names {
                algorithm: "Argon2id",
                iterations: "Argon2id iterations",
                memory: "Argon2id memory",
                memory_mib: "Argon2id memory MiB",
                parallelism: "Argon2id parallelism",
                work: "Argon2id memory times iterations",
            },
        }
    }
}

/// What the parameters of one Argon2 variant are called in errors.
struct Argon2Names {
    algorithm: &'static str,
    iterations: &'static str,
    memory: &'static str,
    memory_mib: &'static str,
    parallelism: &'static str,
    work: &'static str,
}

impl fmt::Display for Argon2Variant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.names().algorithm)
    }
}

/// The settings of a key derivation, as far as they decide what one guess costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfCost {
    /// PBKDF2-HMAC-SHA256.
    Pbkdf2 {
        /// Iteration count.
        iterations: u64,
    },
    /// Argon2, version 0x13.
    Argon2 {
        /// Which Argon2.
        variant: Argon2Variant,
        /// Passes over memory (`t`).
        iterations: u64,
        /// Memory in KiB (`m`).
        memory_kib: u64,
        /// Lanes (`p`).
        parallelism: u64,
    },
    /// AES-KDF, the key transformation of KeePass before Argon2: rounds of AES-256 that a
    /// graphics card runs far faster than a processor.
    AesKdf {
        /// Rounds.
        rounds: u64,
    },
}

/// The least and the most of one parameter a source accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The least accepted.
    pub min: u64,
    /// The most accepted.
    pub max: u64,
}

impl Bounds {
    const fn contains(self, value: u64) -> bool {
        self.min <= value && value <= self.max
    }
}

/// Which costs a source accepts, and below which it warns.
///
/// Below a minimum the derivation is refused: the key would be cheap to guess. Above a
/// maximum it is refused before anything is derived: whoever wrote the settings would make
/// the daemon spend minutes or gigabytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfLimits {
    /// PBKDF2 iterations.
    pub pbkdf2_iterations: Bounds,
    /// PBKDF2 iterations below which [`KdfCost::weakness`] warns.
    pub pbkdf2_recommended_iterations: u64,
    /// Argon2 passes.
    pub argon2_iterations: Bounds,
    /// Argon2 memory, in KiB.
    pub argon2_memory_kib: Bounds,
    /// Argon2 lanes.
    pub argon2_parallelism: Bounds,
    /// The most Argon2 memory in MiB times passes: what bounds the time, where each of
    /// the two alone does not.
    pub argon2_max_work_mib: u64,
    /// Argon2 memory in KiB below which [`KdfCost::weakness`] warns.
    pub argon2_recommended_memory_kib: u64,
    /// AES-KDF rounds. Any count warns: the algorithm is the weakness.
    pub aes_kdf_rounds: Bounds,
}

/// KiB in one MiB.
const KIB_PER_MIB: u64 = 1024;

impl KdfLimits {
    /// For settings a server names, as a Bitwarden server does at prelogin, before
    /// anything authenticates it.
    ///
    /// The minimums are the reference client's: below them its own derivation fails. The
    /// maximums are chaveiro's and leave wide room above the defaults (600000 iterations;
    /// 3 passes over 64 MiB in 4 lanes).
    pub const SERVER: Self = Self {
        pbkdf2_iterations: Bounds { min: 5_000, max: 2_000_000 },
        pbkdf2_recommended_iterations: 600_000,
        argon2_iterations: Bounds { min: 2, max: 10 },
        argon2_memory_kib: Bounds { min: 16 * KIB_PER_MIB, max: 1024 * KIB_PER_MIB },
        argon2_parallelism: Bounds { min: 1, max: 16 },
        // What the two bounds above already allow: it refuses nothing more.
        argon2_max_work_mib: 10 * 1024,
        argon2_recommended_memory_kib: 16 * KIB_PER_MIB,
        aes_kdf_rounds: Bounds { min: 60_000, max: 1_000_000_000 },
    };

    /// For settings read from a database file the user pointed chaveiro at.
    ///
    /// Whoever made the file chose them, and a changed header does not open, so the
    /// minimums only turn away what is weaker than any KeePass client ever wrote by
    /// default (60000 AES-KDF rounds; Argon2 with 2 passes over 1 MiB), and everything
    /// under the recommendation opens with a warning. A client that calibrates for a
    /// delay picks many passes over little memory or one pass over much, so the passes
    /// are bounded together with the memory rather than alone.
    pub const FILE: Self = Self {
        pbkdf2_iterations: Self::SERVER.pbkdf2_iterations,
        pbkdf2_recommended_iterations: Self::SERVER.pbkdf2_recommended_iterations,
        argon2_iterations: Bounds { min: 1, max: 1024 },
        argon2_memory_kib: Bounds { min: KIB_PER_MIB, max: 1024 * KIB_PER_MIB },
        argon2_parallelism: Bounds { min: 1, max: 64 },
        argon2_max_work_mib: 32 * 1024,
        argon2_recommended_memory_kib: Self::SERVER.argon2_recommended_memory_kib,
        aes_kdf_rounds: Self::SERVER.aes_kdf_rounds,
    };
}

/// A parameter below the accepted minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfShortfall {
    /// The parameter, such as `PBKDF2 iterations`.
    pub what: &'static str,
    /// The value offered.
    pub offered: u64,
    /// The least value accepted.
    pub minimum: u64,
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

/// A parameter outside the accepted range, either side of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdfOutOfRange {
    /// The parameter, such as `Argon2id memory`.
    pub what: &'static str,
    /// The accepted range, such as `16 to 1024 MiB`.
    pub expected: String,
    /// The value offered, in the unit of the range.
    pub received: String,
}

impl fmt::Display for KdfOutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}): expected {} | received: {}", self.what, self.expected, self.received)
    }
}

impl std::error::Error for KdfOutOfRange {}

/// Why accepted settings still deserve a warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfWeakness {
    /// PBKDF2 with fewer iterations than recommended.
    Pbkdf2Iterations {
        /// The iteration count.
        iterations: u64,
    },
    /// Argon2 over less memory than recommended.
    Argon2Memory {
        /// Which Argon2.
        variant: Argon2Variant,
        /// The memory, in KiB.
        memory_kib: u64,
    },
    /// AES-KDF, at any number of rounds.
    AesKdf {
        /// The rounds.
        rounds: u64,
    },
}

/// How settings offered now compare with the ones seen before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfComparison {
    /// The same settings.
    Same,
    /// The same algorithm, at least as costly in every parameter and more costly in one.
    Stronger,
    /// The same algorithm, cheaper in some parameter.
    Weaker,
    /// Another algorithm. Iterations, rounds, and Argon2's passes, memory and lanes have
    /// no common measure, so neither is called stronger.
    DifferentAlgorithm,
}

/// Memory as a range or an error shows it: whole MiB where it is, KiB where it is not.
fn memory_text(kib: u64) -> String {
    if kib.is_multiple_of(KIB_PER_MIB) {
        (kib / KIB_PER_MIB).to_string()
    } else {
        format!("{kib} KiB")
    }
}

fn check(
    what: &'static str,
    value: u64,
    bounds: Bounds,
    show: fn(u64) -> String,
    unit: &str,
) -> Result<(), KdfOutOfRange> {
    if bounds.contains(value) {
        return Ok(());
    }
    Err(KdfOutOfRange {
        what,
        expected: format!("{} to {}{unit}", show(bounds.min), show(bounds.max)),
        received: show(value),
    })
}

fn number_text(value: u64) -> String {
    value.to_string()
}

impl KdfCost {
    /// Checks every parameter against `limits`.
    ///
    /// # Errors
    /// The first parameter out of range, below or above.
    pub fn validate(&self, limits: &KdfLimits) -> Result<(), KdfOutOfRange> {
        match *self {
            Self::Pbkdf2 { iterations } => {
                check("PBKDF2 iterations", iterations, limits.pbkdf2_iterations, number_text, "")
            }
            Self::Argon2 { variant, iterations, memory_kib, parallelism } => {
                let names = variant.names();
                check(names.iterations, iterations, limits.argon2_iterations, number_text, "")?;
                check(names.memory, memory_kib, limits.argon2_memory_kib, memory_text, " MiB")?;
                check(names.parallelism, parallelism, limits.argon2_parallelism, number_text, "")?;
                let work_mib = (memory_kib / KIB_PER_MIB).saturating_mul(iterations);
                let work = Bounds { min: 0, max: limits.argon2_max_work_mib };
                check(names.work, work_mib, work, number_text, " MiB")
            }
            Self::AesKdf { rounds } => {
                check("AES-KDF rounds", rounds, limits.aes_kdf_rounds, number_text, "")
            }
        }
    }

    /// Checks every parameter against the maximums of `limits` alone, for a source that
    /// lets its user accept settings below a minimum: what is too cheap to guess is the
    /// user's to accept, and what would cost minutes or gigabytes never is.
    ///
    /// # Errors
    /// The first parameter above its maximum.
    pub fn exceeds(&self, limits: &KdfLimits) -> Result<(), KdfOutOfRange> {
        // Raised to the minimums, only a maximum is left to be out of.
        let raised = match *self {
            Self::Pbkdf2 { iterations } => {
                Self::Pbkdf2 { iterations: iterations.max(limits.pbkdf2_iterations.min) }
            }
            Self::Argon2 { variant, iterations, memory_kib, parallelism } => Self::Argon2 {
                variant,
                iterations: iterations.max(limits.argon2_iterations.min),
                memory_kib: memory_kib.max(limits.argon2_memory_kib.min),
                parallelism: parallelism.max(limits.argon2_parallelism.min),
            },
            Self::AesKdf { rounds } => {
                Self::AesKdf { rounds: rounds.max(limits.aes_kdf_rounds.min) }
            }
        };
        raised.validate(limits)
    }

    /// The first parameter below the minimum of `limits`, if any: the settings a source
    /// reports apart from the ones that are merely out of range, because a key derived
    /// with them is cheap to guess.
    #[must_use]
    pub fn shortfall(&self, limits: &KdfLimits) -> Option<KdfShortfall> {
        let short = |what, offered: u64, minimum: u64| {
            (offered < minimum).then_some(KdfShortfall { what, offered, minimum })
        };
        match *self {
            Self::Pbkdf2 { iterations } => {
                short("PBKDF2 iterations", iterations, limits.pbkdf2_iterations.min)
            }
            Self::Argon2 { variant, iterations, memory_kib, parallelism } => {
                let names = variant.names();
                short(names.iterations, iterations, limits.argon2_iterations.min)
                    .or_else(|| {
                        // Compared in KiB, so 16383 KiB is short of 16 MiB; reported in MiB.
                        (memory_kib < limits.argon2_memory_kib.min).then_some(KdfShortfall {
                            what: names.memory_mib,
                            offered: memory_kib / KIB_PER_MIB,
                            minimum: limits.argon2_memory_kib.min / KIB_PER_MIB,
                        })
                    })
                    .or_else(|| {
                        short(names.parallelism, parallelism, limits.argon2_parallelism.min)
                    })
            }
            Self::AesKdf { rounds } => short("AES-KDF rounds", rounds, limits.aes_kdf_rounds.min),
        }
    }

    /// Why settings `limits` accepts still deserve a warning, if they do.
    #[must_use]
    pub const fn weakness(&self, limits: &KdfLimits) -> Option<KdfWeakness> {
        match *self {
            Self::Pbkdf2 { iterations } if iterations < limits.pbkdf2_recommended_iterations => {
                Some(KdfWeakness::Pbkdf2Iterations { iterations })
            }
            Self::Argon2 { variant, memory_kib, .. }
                if memory_kib < limits.argon2_recommended_memory_kib =>
            {
                Some(KdfWeakness::Argon2Memory { variant, memory_kib })
            }
            Self::AesKdf { rounds } => Some(KdfWeakness::AesKdf { rounds }),
            Self::Pbkdf2 { .. } | Self::Argon2 { .. } => None,
        }
    }

    /// Compares `self`, as offered now, with `known`, the settings seen before.
    #[must_use]
    pub fn compare_with(&self, known: &Self) -> KdfComparison {
        // Every parameter compared one to one, within one algorithm.
        let orders: Vec<Ordering> = match (*self, *known) {
            (Self::Pbkdf2 { iterations: now }, Self::Pbkdf2 { iterations: before }) => {
                vec![now.cmp(&before)]
            }
            (Self::AesKdf { rounds: now }, Self::AesKdf { rounds: before }) => {
                vec![now.cmp(&before)]
            }
            (
                Self::Argon2 { variant, iterations, memory_kib, parallelism },
                Self::Argon2 {
                    variant: variant_before,
                    iterations: iterations_before,
                    memory_kib: memory_before,
                    parallelism: parallelism_before,
                },
            ) if variant == variant_before => vec![
                iterations.cmp(&iterations_before),
                memory_kib.cmp(&memory_before),
                parallelism.cmp(&parallelism_before),
            ],
            _ => return KdfComparison::DifferentAlgorithm,
        };
        if orders.contains(&Ordering::Less) {
            KdfComparison::Weaker
        } else if orders.iter().all(|order| *order == Ordering::Equal) {
            KdfComparison::Same
        } else {
            KdfComparison::Stronger
        }
    }
}

impl fmt::Display for KdfCost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Pbkdf2 { iterations } => write!(f, "PBKDF2-SHA256 with {iterations} iterations"),
            Self::Argon2 { variant, iterations, memory_kib, parallelism } => {
                let memory = if memory_kib.is_multiple_of(KIB_PER_MIB) {
                    format!("{} MiB", memory_kib / KIB_PER_MIB)
                } else {
                    format!("{memory_kib} KiB")
                };
                write!(
                    f,
                    "{variant} with {iterations} iterations, {memory} and parallelism \
                     {parallelism}"
                )
            }
            Self::AesKdf { rounds } => write!(f, "AES-KDF with {rounds} rounds"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn argon(variant: Argon2Variant, iterations: u64, mib: u64, parallelism: u64) -> KdfCost {
        KdfCost::Argon2 { variant, iterations, memory_kib: mib * KIB_PER_MIB, parallelism }
    }

    const fn argon2id(iterations: u64, mib: u64, parallelism: u64) -> KdfCost {
        argon(Argon2Variant::Id, iterations, mib, parallelism)
    }

    #[test]
    fn only_a_maximum_is_exceeded_whatever_falls_short() {
        let file = KdfLimits::FILE;
        // Below the minimum in every parameter: short, and over nothing.
        for cost in [KdfCost::AesKdf { rounds: 1 }, KdfCost::Pbkdf2 { iterations: 1 }] {
            assert!(cost.shortfall(&file).is_some(), "{cost}");
            assert_eq!(cost.exceeds(&file), Ok(()), "{cost}");
        }
        // Short in one parameter and over in another: the one over is named, as it is.
        let lopsided = KdfCost::Argon2 {
            variant: Argon2Variant::D,
            iterations: 0,
            memory_kib: 2048 * KIB_PER_MIB,
            parallelism: 1,
        };
        assert!(lopsided.shortfall(&file).is_some());
        assert_eq!(
            lopsided.exceeds(&file).unwrap_err().to_string(),
            "(Argon2d memory): expected 1 to 1024 MiB | received: 2048"
        );
        assert_eq!(
            KdfCost::AesKdf { rounds: 2_000_000_000 }.exceeds(&file).unwrap_err().to_string(),
            "(AES-KDF rounds): expected 60000 to 1000000000 | received: 2000000000"
        );
        assert_eq!(argon2id(3, 64, 4).exceeds(&file), Ok(()));
    }

    #[test]
    fn a_server_names_settings_inside_its_range_or_is_refused() {
        let cases = [
            (KdfCost::Pbkdf2 { iterations: 5_000 }, None),
            (KdfCost::Pbkdf2 { iterations: 2_000_000 }, None),
            (
                KdfCost::Pbkdf2 { iterations: 4_999 },
                Some("(PBKDF2 iterations): expected 5000 to 2000000 | received: 4999"),
            ),
            (
                KdfCost::Pbkdf2 { iterations: 2_000_001 },
                Some("(PBKDF2 iterations): expected 5000 to 2000000 | received: 2000001"),
            ),
            (argon2id(2, 16, 1), None),
            (argon2id(10, 1024, 16), None),
            (argon2id(1, 64, 4), Some("(Argon2id iterations): expected 2 to 10 | received: 1")),
            (argon2id(11, 64, 4), Some("(Argon2id iterations): expected 2 to 10 | received: 11")),
            (argon2id(3, 15, 4), Some("(Argon2id memory): expected 16 to 1024 MiB | received: 15")),
            (
                argon2id(3, 4096, 4),
                Some("(Argon2id memory): expected 16 to 1024 MiB | received: 4096"),
            ),
            (argon2id(3, 64, 0), Some("(Argon2id parallelism): expected 1 to 16 | received: 0")),
            (argon2id(3, 64, 17), Some("(Argon2id parallelism): expected 1 to 16 | received: 17")),
        ];
        for (cost, expected) in cases {
            let found = cost.validate(&KdfLimits::SERVER).err().map(|error| error.to_string());
            assert_eq!(found.as_deref(), expected, "{cost}");
        }
    }

    #[test]
    fn a_file_opens_with_what_keepass_clients_write_by_default() {
        let defaults = [
            // KeePass 2: AES-KDF, and Argon2d with 2 passes over 1 MiB.
            KdfCost::AesKdf { rounds: 60_000 },
            argon(Argon2Variant::D, 2, 1, 2),
            // KeePassXC: calibrated for a second, tens of passes over 64 MiB.
            argon(Argon2Variant::D, 40, 64, 2),
            // One pass over a gigabyte is a setting RFC 9106 recommends.
            argon(Argon2Variant::Id, 1, 1024, 4),
        ];
        for cost in defaults {
            assert_eq!(cost.validate(&KdfLimits::FILE), Ok(()), "{cost}");
            assert_eq!(cost.shortfall(&KdfLimits::FILE), None, "{cost}");
        }
    }

    #[test]
    fn a_file_that_would_take_minutes_or_gigabytes_is_refused() {
        let cases = [
            (
                KdfCost::AesKdf { rounds: 1_000_000_001 },
                "(AES-KDF rounds): expected 60000 to 1000000000 | received: 1000000001",
            ),
            (
                KdfCost::AesKdf { rounds: u64::MAX },
                "(AES-KDF rounds): expected 60000 to 1000000000 | received: 18446744073709551615",
            ),
            (
                argon(Argon2Variant::D, 2, 1025, 2),
                "(Argon2d memory): expected 1 to 1024 MiB | received: 1025",
            ),
            (
                argon(Argon2Variant::D, 1025, 1, 2),
                "(Argon2d iterations): expected 1 to 1024 | received: 1025",
            ),
            (
                argon(Argon2Variant::Id, 2, 64, 65),
                "(Argon2id parallelism): expected 1 to 64 | received: 65",
            ),
            // Each inside its own range, minutes together.
            (
                argon(Argon2Variant::Id, 33, 1024, 2),
                "(Argon2id memory times iterations): expected 0 to 32768 MiB | received: 33792",
            ),
            (
                KdfCost::Argon2 {
                    variant: Argon2Variant::D,
                    iterations: u64::MAX,
                    memory_kib: u64::MAX,
                    parallelism: u64::MAX,
                },
                "(Argon2d iterations): expected 1 to 1024 | received: 18446744073709551615",
            ),
        ];
        for (cost, expected) in cases {
            let found = cost.validate(&KdfLimits::FILE).map_err(|error| error.to_string());
            assert_eq!(found, Err(expected.to_owned()), "{cost}");
        }
    }

    #[test]
    fn memory_that_is_not_whole_mib_is_shown_in_kib() {
        let cost = KdfCost::Argon2 {
            variant: Argon2Variant::D,
            iterations: 2,
            memory_kib: 512,
            parallelism: 1,
        };
        assert_eq!(
            cost.validate(&KdfLimits::FILE).map_err(|error| error.to_string()),
            Err("(Argon2d memory): expected 1 to 1024 MiB | received: 512 KiB".to_owned())
        );
        assert_eq!(cost.to_string(), "Argon2d with 2 iterations, 512 KiB and parallelism 1");
    }

    #[test]
    fn a_shortfall_names_the_first_parameter_below_the_minimum() {
        let server = [
            (KdfCost::Pbkdf2 { iterations: 5_000 }, None),
            (
                KdfCost::Pbkdf2 { iterations: 1_000 },
                Some("(PBKDF2 iterations): expected at least 5000 | received: 1000"),
            ),
            (argon2id(1, 64, 4), Some("(Argon2id iterations): expected at least 2 | received: 1")),
            (argon2id(3, 8, 4), Some("(Argon2id memory MiB): expected at least 16 | received: 8")),
            (argon2id(3, 64, 0), Some("(Argon2id parallelism): expected at least 1 | received: 0")),
            // Above the maximum is out of range, and not a shortfall.
            (argon2id(11, 4096, 17), None),
        ];
        for (cost, expected) in server {
            let found = cost.shortfall(&KdfLimits::SERVER).map(|shortfall| shortfall.to_string());
            assert_eq!(found.as_deref(), expected, "{cost}");
        }
        let file = [
            (
                KdfCost::AesKdf { rounds: 6_000 },
                Some("(AES-KDF rounds): expected at least 60000 | received: 6000"),
            ),
            (
                KdfCost::Argon2 {
                    variant: Argon2Variant::D,
                    iterations: 2,
                    memory_kib: 1023,
                    parallelism: 1,
                },
                Some("(Argon2d memory MiB): expected at least 1 | received: 0"),
            ),
        ];
        for (cost, expected) in file {
            let found = cost.shortfall(&KdfLimits::FILE).map(|shortfall| shortfall.to_string());
            assert_eq!(found.as_deref(), expected, "{cost}");
        }
    }

    #[test]
    fn accepted_settings_under_the_recommendation_are_a_weakness() {
        let cases = [
            (
                KdfCost::Pbkdf2 { iterations: 599_999 },
                Some(KdfWeakness::Pbkdf2Iterations { iterations: 599_999 }),
            ),
            (KdfCost::Pbkdf2 { iterations: 600_000 }, None),
            (
                KdfCost::AesKdf { rounds: 900_000_000 },
                Some(KdfWeakness::AesKdf { rounds: 900_000_000 }),
            ),
            (
                argon(Argon2Variant::D, 2, 1, 2),
                Some(KdfWeakness::Argon2Memory { variant: Argon2Variant::D, memory_kib: 1024 }),
            ),
            (argon(Argon2Variant::D, 2, 16, 2), None),
            (argon2id(3, 64, 4), None),
        ];
        for (cost, expected) in cases {
            assert_eq!(cost.weakness(&KdfLimits::FILE), expected, "{cost}");
        }
    }

    #[test]
    fn settings_compare_within_one_algorithm_only() {
        let cases = [
            (
                KdfCost::Pbkdf2 { iterations: 600_000 },
                KdfCost::Pbkdf2 { iterations: 600_000 },
                KdfComparison::Same,
            ),
            (
                KdfCost::Pbkdf2 { iterations: 600_001 },
                KdfCost::Pbkdf2 { iterations: 600_000 },
                KdfComparison::Stronger,
            ),
            (
                KdfCost::Pbkdf2 { iterations: 599_999 },
                KdfCost::Pbkdf2 { iterations: 600_000 },
                KdfComparison::Weaker,
            ),
            (
                KdfCost::AesKdf { rounds: 59_999 },
                KdfCost::AesKdf { rounds: 60_000 },
                KdfComparison::Weaker,
            ),
            (argon2id(3, 64, 4), argon2id(3, 64, 4), KdfComparison::Same),
            (argon2id(4, 64, 4), argon2id(3, 64, 4), KdfComparison::Stronger),
            // More of one and less of another is weaker: some attack got cheaper.
            (argon2id(4, 32, 4), argon2id(3, 64, 4), KdfComparison::Weaker),
            (
                argon(Argon2Variant::D, 3, 64, 4),
                argon2id(3, 64, 4),
                KdfComparison::DifferentAlgorithm,
            ),
            (
                argon2id(3, 64, 4),
                KdfCost::Pbkdf2 { iterations: 600_000 },
                KdfComparison::DifferentAlgorithm,
            ),
            (
                KdfCost::AesKdf { rounds: 600_000 },
                KdfCost::Pbkdf2 { iterations: 600_000 },
                KdfComparison::DifferentAlgorithm,
            ),
        ];
        for (now, before, expected) in cases {
            assert_eq!(now.compare_with(&before), expected, "{now} after {before}");
        }
    }

    #[test]
    fn settings_read_in_plain_words() {
        assert_eq!(
            KdfCost::Pbkdf2 { iterations: 600_000 }.to_string(),
            "PBKDF2-SHA256 with 600000 iterations"
        );
        assert_eq!(
            argon2id(3, 64, 4).to_string(),
            "Argon2id with 3 iterations, 64 MiB and parallelism 4"
        );
        assert_eq!(KdfCost::AesKdf { rounds: 60_000 }.to_string(), "AES-KDF with 60000 rounds");
    }
}
