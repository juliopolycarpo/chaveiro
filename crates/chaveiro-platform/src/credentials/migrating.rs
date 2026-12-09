// SPDX-License-Identifier: GPL-3.0-or-later

//! A store that moves entries out of an older one as they are first used.

use std::collections::HashSet;
use std::io;
use std::sync::{Mutex, PoisonError};

use chaveiro_core::secret::SecretBytes;

use super::CredentialStore;

/// A `current` store backed by a `legacy` one: macOS kept its secrets as files before the
/// Keychain, and a token a user logged in with must survive the upgrade.
///
/// An entry moves on its first `get` that finds nothing in `current`: it is written to
/// `current`, read back and compared, and only then removed from `legacy`. Any step that
/// fails leaves the legacy entry in place and returns an error naming the entry, so the
/// secret is never held by neither store. A read that finds the entry in `current` already
/// tries once per process to remove a legacy entry a failed migration left behind. `set`
/// and `delete` clear the legacy entry too, or a deleted token would come back from the
/// old file; `delete` removes the legacy entry first, for the same reason.
#[derive(Debug)]
pub(super) struct MigratingStore<Current, Legacy> {
    current: Current,
    legacy: Legacy,
    /// Names whose legacy entry this process has already dealt with, so a read removes
    /// a leftover file once and not on every call.
    swept: Mutex<HashSet<String>>,
}

impl<Current: CredentialStore, Legacy: CredentialStore> MigratingStore<Current, Legacy> {
    pub(super) fn new(current: Current, legacy: Legacy) -> Self {
        Self { current, legacy, swept: Mutex::default() }
    }

    /// Moves `secret`, the legacy entry `name`, into `current`.
    fn migrate(&self, name: &str, secret: &SecretBytes) -> io::Result<()> {
        self.current
            .set(name, secret.expose())
            .map_err(|error| migration_error(name, "write", &error))?;
        match self.current.get(name).map_err(|error| migration_error(name, "read back", &error))? {
            Some(stored) if stored.expose() == secret.expose() => {}
            Some(stored) => {
                return Err(io::Error::other(format!(
                    "(credential migration of {name}): expected the {} bytes written to read \
                     back | received: {} other bytes; the old entry is kept",
                    secret.len(),
                    stored.len()
                )));
            }
            None => {
                return Err(io::Error::other(format!(
                    "(credential migration of {name}): expected the {} bytes written to read \
                     back | received: no entry; the old entry is kept",
                    secret.len()
                )));
            }
        }
        self.legacy
            .delete(name)
            .map(|_| ())
            .map_err(|error| migration_error(name, "remove the old entry", &error))
    }
}

/// An error for the `step` of moving `name` that failed with `cause`, of the same kind.
fn migration_error(name: &str, step: &str, cause: &io::Error) -> io::Error {
    io::Error::new(
        cause.kind(),
        format!(
            "(credential migration of {name}): expected to {step} | received: {cause}; the old \
             entry is kept"
        ),
    )
}

impl<Current: CredentialStore, Legacy: CredentialStore> CredentialStore
    for MigratingStore<Current, Legacy>
{
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        if let Some(secret) = self.current.get(name)? {
            // A migration whose last step, removing the file, failed leaves this read
            // serving the Keychain copy next to a plaintext one. The first read of a name
            // in this process tries once more to remove it.
            if self.swept.lock().unwrap_or_else(PoisonError::into_inner).insert(name.to_owned()) {
                self.legacy
                    .delete(name)
                    .map_err(|error| migration_error(name, "remove the old entry", &error))?;
            }
            return Ok(Some(secret));
        }
        let Some(secret) = self
            .legacy
            .get(name)
            .map_err(|error| migration_error(name, "read the old entry", &error))?
        else {
            return Ok(None);
        };
        self.migrate(name, &secret)?;
        // The file is gone: nothing left to sweep for this name.
        self.swept.lock().unwrap_or_else(PoisonError::into_inner).insert(name.to_owned());
        Ok(Some(secret))
    }

    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        self.current.set(name, secret)?;
        // The new secret is stored. An old file left behind would hold a stale token.
        self.legacy.delete(name).map(|_| ()).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "(credential {name}): expected the old entry removed after the write | \
                     received: {error}"
                ),
            )
        })
    }

    fn delete(&self, name: &str) -> io::Result<bool> {
        // The old file first: were the Keychain item gone and the file left, the next `get`
        // would migrate the file back and the deleted secret would be live again.
        let removed_legacy = self.legacy.delete(name)?;
        let removed = self.current.delete(name)?;
        Ok(removed || removed_legacy)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::credentials::file::FileCredentialStore;
    use crate::credentials::file::tests::ScratchDirectory;
    use crate::credentials::tests::{check_invalid_names_are_refused, check_store_contract};

    #[derive(Default, Debug)]
    struct MemoryState {
        entries: Mutex<HashMap<String, Vec<u8>>>,
        /// `set` reports success and stores nothing.
        forget_writes: AtomicBool,
        /// `set` stores five other bytes in place of the secret.
        corrupt_writes: AtomicBool,
        fail_writes: AtomicBool,
        fail_deletes: AtomicBool,
    }

    /// An in-memory store whose state the test keeps a handle to.
    #[derive(Clone, Default, Debug)]
    struct MemoryStore(Arc<MemoryState>);

    impl MemoryStore {
        fn holds(&self, name: &str) -> bool {
            self.0.entries.lock().unwrap().contains_key(name)
        }
    }

    impl CredentialStore for MemoryStore {
        fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
            crate::credentials::validate_name(name)?;
            Ok(self.0.entries.lock().unwrap().get(name).cloned().map(SecretBytes::new))
        }

        fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
            crate::credentials::validate_name(name)?;
            crate::credentials::validate_secret_length(secret)?;
            if self.0.fail_writes.load(Ordering::Relaxed) {
                return Err(io::Error::other("(fake store): injected write failure"));
            }
            if self.0.corrupt_writes.load(Ordering::Relaxed) {
                self.0.entries.lock().unwrap().insert(name.to_owned(), b"other".to_vec());
            } else if !self.0.forget_writes.load(Ordering::Relaxed) {
                self.0.entries.lock().unwrap().insert(name.to_owned(), secret.to_vec());
            }
            Ok(())
        }

        fn delete(&self, name: &str) -> io::Result<bool> {
            crate::credentials::validate_name(name)?;
            if self.0.fail_deletes.load(Ordering::Relaxed) {
                return Err(io::Error::other("(fake store): injected delete failure"));
            }
            Ok(self.0.entries.lock().unwrap().remove(name).is_some())
        }
    }

    fn pair() -> (MemoryStore, MemoryStore, MigratingStore<MemoryStore, MemoryStore>) {
        let (current, legacy) = (MemoryStore::default(), MemoryStore::default());
        let store = MigratingStore::new(current.clone(), legacy.clone());
        (current, legacy, store)
    }

    #[test]
    fn a_migrating_store_meets_the_store_contract() {
        let (_, _, store) = pair();
        check_store_contract(&store, "");
        check_invalid_names_are_refused(&store);
    }

    #[test]
    fn a_legacy_entry_moves_on_first_read() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"old token");
        assert!(current.holds("api-key"), "(current): expected the entry written");
        assert!(!legacy.holds("api-key"), "(legacy): expected the entry removed");
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"old token");
    }

    #[test]
    fn an_entry_in_both_stores_reads_from_the_current_one() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"stale").unwrap();
        current.set("api-key", b"fresh").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"fresh");
    }

    #[test]
    fn a_missing_entry_is_none_in_both() {
        let (_, _, store) = pair();
        assert!(store.get("api-key").unwrap().is_none());
    }

    #[test]
    fn a_failed_write_keeps_the_old_entry_and_names_it() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        current.0.fail_writes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(credential migration of api-key): expected to write | received: (fake store): \
             injected write failure; the old entry is kept"
        );
        assert!(legacy.holds("api-key"), "(legacy): expected the entry kept");
    }

    #[test]
    fn a_write_that_does_not_read_back_keeps_the_old_entry() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        current.0.forget_writes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(credential migration of api-key): expected the 9 bytes written to read back | \
             received: no entry; the old entry is kept"
        );
        assert!(legacy.holds("api-key"), "(legacy): expected the entry kept");
    }

    #[test]
    fn a_write_that_reads_back_other_bytes_keeps_the_old_entry() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        current.0.corrupt_writes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert!(
            error.to_string().ends_with("received: 5 other bytes; the old entry is kept"),
            "(error): expected the length found | received: {error}"
        );
        assert!(legacy.holds("api-key"), "(legacy): expected the entry kept");
    }

    #[test]
    fn a_legacy_entry_that_cannot_be_removed_is_an_error_naming_it() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old token").unwrap();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(credential migration of api-key): expected to remove the old entry | received:"
            ),
            "(error): expected the entry and the step | received: {error}"
        );
        assert!(current.holds("api-key"), "(current): expected the verified copy kept");
        assert!(legacy.holds("api-key"));

        // The next read finds the Keychain copy; it must still retry removing the file.
        legacy.0.fail_deletes.store(false, Ordering::Relaxed);
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"old token");
        assert!(
            !legacy.holds("api-key"),
            "(legacy after the retry): expected the plaintext entry removed"
        );
    }

    #[test]
    fn a_legacy_entry_that_still_cannot_be_removed_is_reported_once_per_process() {
        let (current, legacy, store) = pair();
        current.set("api-key", b"kept").unwrap();
        legacy.set("api-key", b"old token").unwrap();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        let error = store.get("api-key").unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(credential migration of api-key): expected to remove the old entry | received:"
            ),
            "(first read): expected the entry and the step | received: {error}"
        );
        // Tried once for this name: later reads serve the Keychain copy.
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
        assert!(legacy.holds("api-key"), "(legacy): expected the entry kept");
    }

    #[test]
    fn a_name_without_a_legacy_entry_is_not_swept_again() {
        let (current, legacy, store) = pair();
        current.set("api-key", b"kept").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
        // A file that appears later is not this process's to remove on every read.
        legacy.set("api-key", b"late").unwrap();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
    }

    #[test]
    fn an_unreadable_legacy_entry_is_an_error_naming_it() {
        let state = ScratchDirectory::new("migrating-unreadable");
        let legacy = FileCredentialStore::new(state.path());
        // A directory in place of the file is refused by the file store.
        std::fs::create_dir_all(state.path().join("credentials").join("api-key")).unwrap();
        let store = MigratingStore::new(MemoryStore::default(), legacy);
        let error = store.get("api-key").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
        assert!(
            error.to_string().starts_with(
                "(credential migration of api-key): expected to read the old entry | received:"
            ),
            "(error): expected the entry and the step | received: {error}"
        );
    }

    #[test]
    fn a_file_entry_moves_and_its_file_is_removed() {
        let state = ScratchDirectory::new("migrating-file");
        let legacy = FileCredentialStore::new(state.path());
        legacy.set("api-key", b"from a file").unwrap();
        let current = MemoryStore::default();
        let store = MigratingStore::new(current.clone(), legacy);
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"from a file");
        assert!(current.holds("api-key"));
        assert!(
            !state.path().join("credentials").join("api-key").exists(),
            "(old file): expected it removed after the move"
        );
    }

    #[test]
    fn set_removes_a_legacy_entry_so_it_cannot_return() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old").unwrap();
        store.set("api-key", b"new").unwrap();
        assert!(!legacy.holds("api-key"), "(legacy): expected it removed by set");
        assert_eq!(current.get("api-key").unwrap().unwrap().expose(), b"new");
    }

    #[test]
    fn a_failed_legacy_removal_after_set_names_the_entry() {
        let (_, legacy, store) = pair();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        let error = store.set("api-key", b"new").unwrap_err();
        assert!(
            error.to_string().starts_with(
                "(credential api-key): expected the old entry removed after the write | received:"
            ),
            "(error): expected the entry | received: {error}"
        );
    }

    /// A delete that cannot remove the old file must leave the Keychain item alone: with the
    /// item gone and the file left, the next `get` migrates the file back and a logged-out
    /// token is live again.
    #[test]
    fn a_failed_delete_does_not_bring_the_old_entry_back() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old file").unwrap();
        current.set("api-key", b"in the keychain").unwrap();
        legacy.0.fail_deletes.store(true, Ordering::Relaxed);
        let error = store.delete("api-key").unwrap_err();
        assert!(
            error.to_string().contains("injected delete failure"),
            "(delete): expected the legacy failure | received: {error}"
        );
        legacy.0.fail_deletes.store(false, Ordering::Relaxed);
        let after = store.get("api-key").unwrap().map(|secret| secret.expose().to_vec());
        assert_eq!(
            after.as_deref(),
            Some(&b"in the keychain"[..]),
            "(get after a failed delete): expected the Keychain item, not the old file's value"
        );
    }

    #[test]
    fn delete_removes_both_copies() {
        let (current, legacy, store) = pair();
        legacy.set("api-key", b"old").unwrap();
        assert!(store.delete("api-key").unwrap(), "(delete of a legacy-only entry): expected true");
        assert!(store.get("api-key").unwrap().is_none(), "(get after delete): expected None");
        current.set("api-key", b"new").unwrap();
        legacy.set("api-key", b"old").unwrap();
        assert!(store.delete("api-key").unwrap());
        assert!(!current.holds("api-key") && !legacy.holds("api-key"));
        assert!(!store.delete("api-key").unwrap(), "(second delete): expected false");
    }
}
