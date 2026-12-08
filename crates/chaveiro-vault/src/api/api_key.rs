// SPDX-License-Identifier: GPL-3.0-or-later

//! A personal API key: the `client_id` and `client_secret` the web vault shows under
//! "View API key".
//!
//! The key logs in without the master password and without the second step, so it is a
//! secret in its own right. It never decrypts anything: the vault stays encrypted under
//! the master password.

use std::fmt;

use zeroize::Zeroizing;

/// The longest secret accepted. Servers issue 30 characters; anything near this limit is
/// something else pasted by mistake.
const MAX_SECRET_LENGTH: usize = 1024;

/// A personal API key, checked for shape. `Debug` shows neither half.
#[derive(Clone)]
pub struct ApiKey {
    client_id: String,
    client_secret: Zeroizing<String>,
}

/// Why a key was refused before anything was sent. It never carries what was typed:
/// a secret pasted into the wrong field must not end up in a terminal or a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyError {
    /// `client_id` or `client_secret`.
    pub field: &'static str,
    /// The shape expected.
    pub expected: &'static str,
    /// What arrived, described without its value.
    pub received: String,
}

impl fmt::Display for ApiKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}): expected {} | received: {}", self.field, self.expected, self.received)
    }
}

impl std::error::Error for ApiKeyError {}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKey").finish_non_exhaustive()
    }
}

impl ApiKey {
    /// A personal key, `user.<uuid>` and its secret, without the blanks around them.
    ///
    /// # Errors
    /// [`ApiKeyError`] naming the field: an organization or installation key, a
    /// `client_id` that is not `user.` and a UUID, an empty secret, or a secret with blanks
    /// or control characters inside.
    pub fn new(client_id: &str, client_secret: &str) -> Result<Self, ApiKeyError> {
        let client_id = client_id.trim();
        check_client_id(client_id)?;
        let client_secret = client_secret.trim();
        check_client_secret(client_secret)?;
        Ok(Self {
            client_id: client_id.to_owned(),
            client_secret: Zeroizing::new(client_secret.to_owned()),
        })
    }

    /// `user.<uuid>`.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The secret half.
    #[must_use]
    pub fn client_secret(&self) -> &str {
        &self.client_secret
    }
}

fn check_client_id(client_id: &str) -> Result<(), ApiKeyError> {
    const EXPECTED: &str = "user.<uuid>, the personal API key of the account";
    let refused =
        |received: String| ApiKeyError { field: "client_id", expected: EXPECTED, received };
    // Other kinds of keys use the same grant, but log in as something that has no vault
    // to decrypt with a master password. Only their prefix is shown.
    for other in ["organization.", "installation."] {
        if client_id.starts_with(other) {
            return Err(refused(format!(
                "\"{other}…\"; only personal keys are supported, organization and \
                 installation keys are not"
            )));
        }
    }
    match client_id.strip_prefix("user.") {
        None if client_id.is_empty() => Err(refused("nothing".to_owned())),
        None => Err(refused(format!(
            "{} characters without the user. prefix",
            client_id.chars().count()
        ))),
        Some(rest) if !is_uuid(rest) => {
            Err(refused("\"user.…\" followed by something that is not a UUID".to_owned()))
        }
        Some(_) => Ok(()),
    }
}

fn check_client_secret(client_secret: &str) -> Result<(), ApiKeyError> {
    const EXPECTED: &str = "the key's secret, one word of printable characters";
    let refused =
        |received: String| ApiKeyError { field: "client_secret", expected: EXPECTED, received };
    let length = client_secret.chars().count();
    if length == 0 {
        return Err(refused("nothing".to_owned()));
    }
    if length > MAX_SECRET_LENGTH {
        return Err(refused(format!("{length} characters, more than {MAX_SECRET_LENGTH}")));
    }
    if client_secret.chars().any(|character| character.is_whitespace() || character.is_control()) {
        return Err(refused(format!("{length} characters with blanks or control characters")));
    }
    Ok(())
}

/// `8-4-4-4-12` hexadecimal digits, in any case.
fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8, 4, 4, 4, 12]).all(|(group, length)| {
            group.len() == length && group.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT_ID: &str = "user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f";

    #[test]
    fn a_personal_key_is_kept_without_its_surrounding_blanks() {
        let key = ApiKey::new(&format!(" {CLIENT_ID}\n"), "\tAbCdEf0123456789\r\n").unwrap();
        assert_eq!(key.client_id(), CLIENT_ID);
        assert_eq!(key.client_secret(), "AbCdEf0123456789");
        assert_eq!(format!("{key:?}"), "ApiKey { .. }", "(Debug): expected neither half shown");
    }

    #[test]
    fn other_kinds_of_keys_are_refused_by_their_prefix_only() {
        let error = ApiKey::new("organization.6f2b1c0e-3d4a", "secret").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(client_id): expected user.<uuid>, the personal API key of the account | received: \
             \"organization.…\"; only personal keys are supported, organization and \
             installation keys are not"
        );
        let error = ApiKey::new("installation.1", "secret").unwrap_err();
        assert!(error.received.starts_with("\"installation.…\""), "received: {error}");
    }

    #[test]
    fn a_client_id_of_another_shape_is_refused_without_echoing_it() {
        let pasted_secret = "AbCdEf0123456789AbCdEf01234567";
        for (client_id, received) in [
            ("", "nothing"),
            (pasted_secret, "30 characters without the user. prefix"),
            ("user.1234", "\"user.…\" followed by something that is not a UUID"),
            (
                "user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5g",
                "\"user.…\" followed by something that is not a UUID",
            ),
        ] {
            let error = ApiKey::new(client_id, "secret").unwrap_err();
            assert_eq!((error.field, error.received.as_str()), ("client_id", received));
            assert!(
                client_id.len() < 6 || !error.to_string().contains(client_id),
                "(client_id error): expected the value left out | received: {error}"
            );
        }
        assert!(ApiKey::new("user.6F2B1C0E-3D4A-4B5C-8D9E-0A1B2C3D4E5F", "secret").is_ok());
    }

    #[test]
    fn a_secret_that_is_empty_too_long_or_not_one_word_is_refused_without_echoing_it() {
        let long = "x".repeat(MAX_SECRET_LENGTH + 1);
        for (secret, received) in [
            ("  ", "nothing".to_owned()),
            ("two words", "9 characters with blanks or control characters".to_owned()),
            ("bell\u{7}", "5 characters with blanks or control characters".to_owned()),
            (long.as_str(), format!("{} characters, more than 1024", MAX_SECRET_LENGTH + 1)),
        ] {
            let error = ApiKey::new(CLIENT_ID, secret).unwrap_err();
            assert_eq!(error.field, "client_secret");
            assert_eq!(error.received, received);
        }
    }

    #[test]
    fn only_the_canonical_uuid_layout_counts_as_a_uuid() {
        assert!(is_uuid("6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f"));
        assert!(!is_uuid("6f2b1c0e3d4a4b5c8d9e0a1b2c3d4e5f"));
        assert!(!is_uuid("6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f-"));
        assert!(!is_uuid(""));
    }
}
