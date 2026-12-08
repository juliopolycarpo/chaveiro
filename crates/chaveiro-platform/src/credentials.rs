// SPDX-License-Identifier: GPL-3.0-or-later

//! A small store for the few named secrets that must survive a restart, such as the API
//! key and the refresh token.
//!
//! On Windows the secrets go to Credential Manager (`CredentialManagerStore`), which
//! encrypts them with the user's logon credentials. Elsewhere they are files only the user
//! can read ([`FileCredentialStore`]); the Secret Service over D-Bus is a later step.
//!
//! Only the daemon writes credentials, and only one daemon runs; the CLI and the GUI go
//! through it. That rule matters: Credential Manager was seen losing writes and deletes
//! when several processes changed it at once.
//!
//! Names are `[a-z0-9._-]+`, at most [`MAX_NAME_LENGTH`] bytes and not starting with a
//! dot, so a name is always a plain file name. Secrets are at most [`MAX_SECRET_LENGTH`]
//! bytes, the Credential Manager limit, so a secret that fits one store fits the other.

use std::io;
use std::path::Path;

use chaveiro_core::secret::SecretBytes;

// Crate-visible for the scratch directory its tests share with the configuration file's.
pub(crate) mod file;
#[cfg(windows)]
mod windows;

pub use file::FileCredentialStore;
#[cfg(windows)]
pub use windows::CredentialManagerStore;

/// Longest accepted name, in bytes.
pub const MAX_NAME_LENGTH: usize = 64;

/// Largest accepted secret, in bytes: `CRED_MAX_CREDENTIAL_BLOB_SIZE` on Windows.
pub const MAX_SECRET_LENGTH: usize = 2560;

/// Named secrets that persist across restarts.
pub trait CredentialStore: Send + Sync {
    /// The secret stored under `name`, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a name outside the rules in the module docs,
    /// [`io::ErrorKind::PermissionDenied`] when the stored secret is not private to the
    /// user, and the system's error when it cannot be read.
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>>;

    /// Stores `secret` under `name`, replacing any previous one.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for an invalid name or a secret over
    /// [`MAX_SECRET_LENGTH`], and the system's error when it cannot be written.
    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()>;

    /// Removes the secret under `name`. Returns false when there was none.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for an invalid name, and the system's error when
    /// it cannot be removed.
    fn delete(&self, name: &str) -> io::Result<bool>;
}

/// The store for this system: Credential Manager on Windows, files under
/// `<state_dir>/credentials/` elsewhere.
#[must_use]
pub fn default_store(state_dir: &Path) -> Box<dyn CredentialStore> {
    #[cfg(windows)]
    {
        // Credential Manager keeps the secrets in the user profile, not the state directory.
        let _ = state_dir;
        Box::new(CredentialManagerStore::new())
    }
    #[cfg(not(windows))]
    {
        Box::new(FileCredentialStore::new(state_dir))
    }
}

/// Refuses a name outside `[a-z0-9._-]+`, longer than [`MAX_NAME_LENGTH`], or starting
/// with a dot (which also rules out `.` and `..`, and the store's own temporary files).
fn validate_name(name: &str) -> io::Result<()> {
    let allowed =
        |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte);
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME_LENGTH
        && !name.starts_with('.')
        && name.bytes().all(|byte| allowed(&byte));
    if valid {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "(credential name): expected [a-z0-9._-]+, 1 to {MAX_NAME_LENGTH} bytes, not \
             starting with '.' | received: {name:?}"
        ),
    ))
}

/// Refuses a secret over [`MAX_SECRET_LENGTH`].
fn validate_secret_length(secret: &[u8]) -> io::Result<()> {
    if secret.len() <= MAX_SECRET_LENGTH {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "(credential length): expected at most {MAX_SECRET_LENGTH} bytes | received: {} bytes",
            secret.len()
        ),
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const INVALID_NAMES: [&str; 9] =
        ["", ".", "..", ".hidden", "Upper", "a/b", "a\\b", "space d", "ção"];

    /// The contract every store must meet, run against `store` with names under `prefix`.
    pub(crate) fn check_store_contract(store: &dyn CredentialStore, prefix: &str) {
        let name = format!("{prefix}round-trip");
        assert!(store.get(&name).unwrap().is_none(), "(get {name}): expected None before set");
        assert!(!store.delete(&name).unwrap(), "(delete {name}): expected false before set");

        store.set(&name, b"first secret").unwrap();
        assert_eq!(store.get(&name).unwrap().unwrap().expose(), b"first secret");
        store.set(&name, b"second").unwrap();
        assert_eq!(
            store.get(&name).unwrap().unwrap().expose(),
            b"second",
            "(get after overwrite): expected the newer, shorter secret"
        );

        let empty = format!("{prefix}empty");
        store.set(&empty, b"").unwrap();
        assert!(store.get(&empty).unwrap().unwrap().is_empty());
        assert!(store.delete(&empty).unwrap());

        let largest = vec![0xC3_u8; MAX_SECRET_LENGTH];
        store.set(&name, &largest).unwrap();
        assert_eq!(store.get(&name).unwrap().unwrap().expose(), largest);
        let error = store.set(&name, &[0; MAX_SECRET_LENGTH + 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");

        assert!(store.delete(&name).unwrap(), "(first delete): expected true");
        assert!(!store.delete(&name).unwrap(), "(second delete): expected false");
        assert!(store.get(&name).unwrap().is_none(), "(get after delete): expected None");
    }

    /// Every operation refuses every invalid name before touching the system.
    pub(crate) fn check_invalid_names_are_refused(store: &dyn CredentialStore) {
        for name in INVALID_NAMES {
            for (operation, result) in [
                ("get", store.get(name).map(|_| ())),
                ("set", store.set(name, b"x")),
                ("delete", store.delete(name).map(|_| ())),
            ] {
                let error = result.unwrap_err();
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::InvalidInput,
                    "({operation} {name:?}): expected InvalidInput | received: {error}"
                );
            }
        }
    }

    #[test]
    fn names_follow_the_file_name_rules() {
        for name in ["api-key", "refresh_token", "v1.2", "0", &"a".repeat(MAX_NAME_LENGTH)] {
            assert!(validate_name(name).is_ok(), "(name {name:?}): expected valid");
        }
        for name in INVALID_NAMES.iter().copied().chain([&*"a".repeat(MAX_NAME_LENGTH + 1)]) {
            let error = validate_name(name).unwrap_err();
            assert!(
                error.to_string().contains(&format!("received: {name:?}")),
                "(error for {name:?}): expected the name in the message | received: {error}"
            );
        }
    }

    #[test]
    fn secret_length_is_capped_at_the_credential_manager_limit() {
        assert!(validate_secret_length(&[0; MAX_SECRET_LENGTH]).is_ok());
        let error = validate_secret_length(&[0; MAX_SECRET_LENGTH + 1]).unwrap_err();
        assert!(error.to_string().contains("received: 2561 bytes"), "received: {error}");
    }

    /// Process id and start time: Windows reuses process ids quickly, so the id alone could
    /// meet a credential an earlier, killed test run left behind.
    pub(crate) fn unique_test_label() -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        format!("{}-{nanos}", std::process::id())
    }

    /// Held by every test that changes Credential Manager. It loses writes and deletes made
    /// concurrently; nextest runs these tests one at a time (`.config/nextest.toml`), and
    /// this lock does the same for the threads of `cargo test`.
    pub(crate) fn credential_manager_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn default_store_keeps_a_secret_until_it_is_deleted() {
        let _serial = credential_manager_lock();
        let state_dir = file::tests::ScratchDirectory::new("default-store");
        let store = default_store(state_dir.path());
        let name = format!("default-store-test-{}", unique_test_label());
        // Credential Manager is shared with the rest of the system: delete even on failure.
        let _cleanup = DeleteOnDrop { store: &*store, name: &name };
        store.set(&name, b"kept").unwrap();
        assert_eq!(store.get(&name).unwrap().unwrap().expose(), b"kept");
        assert!(store.delete(&name).unwrap());
    }

    /// Deletes a credential when the test ends, passing or not.
    pub(crate) struct DeleteOnDrop<'a> {
        pub(crate) store: &'a dyn CredentialStore,
        pub(crate) name: &'a str,
    }

    impl Drop for DeleteOnDrop<'_> {
        fn drop(&mut self) {
            let _ = self.store.delete(self.name);
        }
    }
}
