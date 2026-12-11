// SPDX-License-Identifier: GPL-3.0-or-later

//! The one error type of the crate.

use std::fmt;

/// Why a KDBX file could not be read.
///
/// No variant ever holds key bytes, passwords or plaintext. `received` fields describe the
/// shape of what arrived (a length, a header value), never secret contents. The display text
/// follows the house shape `(what): expected <shape> | received: <value>`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdbxError {
    /// The header HMAC (KDBX 4) or the stream start bytes (KDBX 3) did not match. Either
    /// the credentials are not the ones the database was encrypted with, or the header was
    /// changed; the format cannot tell the two apart.
    WrongKey,
    /// Input that does not have the shape the format requires.
    Corrupt {
        /// What was being read.
        what: &'static str,
        /// The shape the format requires.
        expected: String,
        /// What arrived instead.
        received: String,
    },
    /// Well-formed input that uses a format version, algorithm or feature this crate does
    /// not implement.
    Unsupported {
        /// What was being read.
        what: &'static str,
        /// What this crate implements.
        expected: String,
        /// What arrived.
        received: String,
    },
    /// A size, count or cost above a resource cap. Nothing past the cap was allocated or
    /// derived.
    LimitExceeded {
        /// The quantity that is capped.
        what: &'static str,
        /// The cap.
        limit: u64,
        /// The offending value, or a description when the value was never fully read.
        received: String,
    },
    /// Credentials that cannot form a key: no password and no key file, or a key file that
    /// is a recognised key file format but is malformed.
    InvalidKey {
        /// What was being read.
        what: &'static str,
        /// The shape required.
        expected: String,
        /// What arrived.
        received: String,
    },
}

impl KdbxError {
    pub(crate) fn corrupt(
        what: &'static str,
        expected: impl Into<String>,
        received: impl Into<String>,
    ) -> Self {
        Self::Corrupt { what, expected: expected.into(), received: received.into() }
    }

    pub(crate) fn unsupported(
        what: &'static str,
        expected: impl Into<String>,
        received: impl Into<String>,
    ) -> Self {
        Self::Unsupported { what, expected: expected.into(), received: received.into() }
    }

    pub(crate) fn limit(what: &'static str, limit: u64, received: impl Into<String>) -> Self {
        Self::LimitExceeded { what, limit, received: received.into() }
    }

    pub(crate) fn invalid_key(
        what: &'static str,
        expected: impl Into<String>,
        received: impl Into<String>,
    ) -> Self {
        Self::InvalidKey { what, expected: expected.into(), received: received.into() }
    }

    /// True for [`KdbxError::WrongKey`], the one outcome a caller answers by asking for the
    /// credentials again.
    #[must_use]
    pub fn is_wrong_key(&self) -> bool {
        matches!(self, Self::WrongKey)
    }
}

impl fmt::Display for KdbxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongKey => f.write_str(
                "(composite key): expected the credentials the database was encrypted with \
                 | received: credentials that do not match, or a changed header",
            ),
            Self::Corrupt { what, expected, received }
            | Self::Unsupported { what, expected, received }
            | Self::InvalidKey { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
            Self::LimitExceeded { what, limit, received } => {
                write!(f, "({what}): expected at most {limit} | received: {received}")
            }
        }
    }
}

impl std::error::Error for KdbxError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_name_the_subject_the_expectation_and_what_arrived() {
        assert_eq!(
            KdbxError::corrupt("header field", "4 bytes", "2 bytes").to_string(),
            "(header field): expected 4 bytes | received: 2 bytes"
        );
        assert_eq!(
            KdbxError::unsupported("file format", "KDBX 3 or 4", "KDBX 1").to_string(),
            "(file format): expected KDBX 3 or 4 | received: KDBX 1"
        );
        assert_eq!(
            KdbxError::limit("Argon2 memory", 1024, "4096").to_string(),
            "(Argon2 memory): expected at most 1024 | received: 4096"
        );
        assert_eq!(
            KdbxError::invalid_key("credentials", "a password or a key file", "neither")
                .to_string(),
            "(credentials): expected a password or a key file | received: neither"
        );
        assert!(KdbxError::WrongKey.to_string().starts_with("(composite key): expected"));
    }

    #[test]
    fn only_wrong_key_asks_for_the_credentials_again() {
        assert!(KdbxError::WrongKey.is_wrong_key());
        assert!(!KdbxError::corrupt("x", "y", "z").is_wrong_key());
    }
}
