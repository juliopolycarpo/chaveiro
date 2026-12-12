// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS: which Keychain holds the secrets, and the moves into it.
//!
//! A binary with the `keychain-access-groups` entitlement (the Developer ID build, #48)
//! stores in the data protection keychain, which honours the accessibility class the items
//! ask for. Any other binary, such as an ad-hoc signed build or `cargo run`, keeps the login
//! keychain. Entries move one way only, toward the keychain in use: files into the login
//! keychain, and login keychain items into the data protection keychain, each on the first
//! read that finds nothing in the newer place (see [`MigratingStore`]).
//!
//! The choice and the layering have no system calls, so every system builds and tests them;
//! the Security framework calls are in `keychain`.

// Hence no dead-code warnings for the parts only macOS uses.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use super::CredentialStore;
use super::migrating::{MigratingStore, MigrationTarget};

/// The keychain a `KeychainStore` reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeychainKind {
    /// The file-based login keychain, which every process of the user may use.
    Login,
    /// The data protection keychain, which needs the `keychain-access-groups` entitlement.
    DataProtection,
}

impl KeychainKind {
    /// How `chaveiro status` and the daemon's log name the store.
    pub(super) const fn description(self) -> &'static str {
        match self {
            Self::Login => "macOS login Keychain",
            Self::DataProtection => "macOS data protection Keychain",
        }
    }
}

/// What the running binary's code signature grants. A trait so tests stand in for the
/// system, which can say yes only to a Developer ID signed binary with a provisioning
/// profile.
pub(super) trait KeychainEntitlements {
    /// Whether the `keychain-access-groups` entitlement is present.
    fn grants_keychain_access_groups(&self) -> bool;
}

/// The keychain a binary with `entitlements` can use: the data protection keychain when the
/// entitlement is there, the login keychain when it is not.
pub(super) fn choose_keychain(entitlements: &dyn KeychainEntitlements) -> KeychainKind {
    if entitlements.grants_keychain_access_groups() {
        KeychainKind::DataProtection
    } else {
        KeychainKind::Login
    }
}

/// The store for `kind`, with what earlier versions kept moving into it.
///
/// - Login: `login` with the `files` of the first versions moving in.
/// - Data protection: `data_protection`, with the `login` keychain moving in, and through it
///   the `files`. A file therefore passes the login keychain on its way, and a `set` or a
///   `delete` clears all three places, so no older copy of a secret outlives a newer one.
///   An item in both keychains is the login one's, which replaces the data protection copy:
///   a build without the entitlement keeps logging in and out in the login keychain, so
///   what it holds was written after an entitled build moved the item. That build cannot
///   reach the data protection keychain, so a logout from it cannot clear that copy, and an
///   entitled build serves it again. Logging out from the build that logged in avoids this.
///
/// Both keychain stores are passed so the caller builds them the same way whatever the
/// choice; the one `kind` does not name is dropped unused.
pub(super) fn layered_store<Login, DataProtection, Files>(
    kind: KeychainKind,
    login: Login,
    data_protection: DataProtection,
    files: Files,
) -> Box<dyn CredentialStore>
where
    Login: MigrationTarget + 'static,
    DataProtection: MigrationTarget + 'static,
    Files: CredentialStore + 'static,
{
    let from_files = MigratingStore::new(login, files);
    match kind {
        KeychainKind::Login => Box::new(from_files),
        KeychainKind::DataProtection => {
            Box::new(MigratingStore::new(data_protection, from_files).legacy_wins_conflicts())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::migrating::tests::MemoryStore;

    /// Entitlements that are granted or are not, as the test says.
    struct NamedEntitlements {
        keychain_access_groups: bool,
    }

    impl KeychainEntitlements for NamedEntitlements {
        fn grants_keychain_access_groups(&self) -> bool {
            self.keychain_access_groups
        }
    }

    /// Three in-memory places standing for the login keychain, the data protection
    /// keychain and the files, and the store `layered_store` builds over them.
    struct Layers {
        login: MemoryStore,
        data_protection: MemoryStore,
        files: MemoryStore,
        store: Box<dyn CredentialStore>,
    }

    fn layers(kind: KeychainKind) -> Layers {
        let (login, data_protection, files) =
            (MemoryStore::default(), MemoryStore::default(), MemoryStore::default());
        let store = layered_store(kind, login.clone(), data_protection.clone(), files.clone());
        Layers { login, data_protection, files, store }
    }

    fn secret_of(store: &dyn CredentialStore, name: &str) -> Option<Vec<u8>> {
        store.get(name).unwrap().map(|secret| secret.expose().to_vec())
    }

    #[test]
    fn the_entitlement_picks_the_data_protection_keychain() {
        for (granted, expected) in
            [(true, KeychainKind::DataProtection), (false, KeychainKind::Login)]
        {
            let chosen = choose_keychain(&NamedEntitlements { keychain_access_groups: granted });
            assert_eq!(
                chosen, expected,
                "(keychain for keychain-access-groups granted={granted}): expected \
                 {expected:?} | received: {chosen:?}"
            );
        }
    }

    #[test]
    fn each_keychain_is_named_for_the_status_line() {
        assert_eq!(KeychainKind::Login.description(), "macOS login Keychain");
        assert_eq!(KeychainKind::DataProtection.description(), "macOS data protection Keychain");
    }

    #[test]
    fn without_the_entitlement_files_move_into_the_login_keychain_and_nothing_else_is_used() {
        let layers = layers(KeychainKind::Login);
        layers.files.set("api-key", b"from a file").unwrap();
        assert_eq!(secret_of(&*layers.store, "api-key").as_deref(), Some(&b"from a file"[..]));
        assert!(layers.login.holds("api-key"), "(login keychain): expected the entry moved in");
        assert!(!layers.files.holds("api-key"), "(files): expected the entry removed");

        layers.store.set("refresh-token", b"new").unwrap();
        assert!(layers.login.holds("refresh-token"), "(login keychain): expected the write");
        assert!(
            !layers.data_protection.holds("api-key")
                && !layers.data_protection.holds("refresh-token"),
            "(data protection keychain): expected it never touched without the entitlement"
        );
    }

    #[test]
    fn a_login_keychain_item_moves_into_the_data_protection_keychain_once() {
        let layers = layers(KeychainKind::DataProtection);
        layers.login.set("api-key", b"in the login keychain").unwrap();
        assert_eq!(
            secret_of(&*layers.store, "api-key").as_deref(),
            Some(&b"in the login keychain"[..])
        );
        assert!(
            layers.data_protection.holds("api-key"),
            "(data protection keychain): expected the item moved in"
        );
        assert!(!layers.login.holds("api-key"), "(login keychain): expected the item removed");
        // The second read finds it where it is now; the old places stay empty.
        assert_eq!(
            secret_of(&*layers.store, "api-key").as_deref(),
            Some(&b"in the login keychain"[..])
        );
        assert!(!layers.login.holds("api-key") && !layers.files.holds("api-key"));
    }

    #[test]
    fn a_file_reaches_the_data_protection_keychain_through_the_login_keychain() {
        let layers = layers(KeychainKind::DataProtection);
        layers.files.set("api-key", b"from a file").unwrap();
        assert_eq!(secret_of(&*layers.store, "api-key").as_deref(), Some(&b"from a file"[..]));
        assert!(layers.data_protection.holds("api-key"), "(data protection keychain): expected it");
        assert!(
            !layers.login.holds("api-key") && !layers.files.holds("api-key"),
            "(older places): expected both emptied"
        );
    }

    #[test]
    fn an_item_in_the_login_keychain_replaces_a_stale_data_protection_copy() {
        // An entitled build moved the item; a build without the entitlement then logged in
        // again, which only reaches the login keychain.
        let layers = layers(KeychainKind::DataProtection);
        layers.data_protection.set("api-key", b"stale").unwrap();
        layers.login.set("api-key", b"newer").unwrap();
        assert_eq!(secret_of(&*layers.store, "api-key").as_deref(), Some(&b"newer"[..]));
        assert!(
            !layers.login.holds("api-key"),
            "(login keychain): expected the item moved on the first read"
        );
        assert_eq!(
            secret_of(&layers.data_protection, "api-key").as_deref(),
            Some(&b"newer"[..]),
            "(data protection keychain): expected the newer item to replace the stale one"
        );
    }

    #[test]
    fn a_data_protection_item_alone_is_served_and_kept() {
        let layers = layers(KeychainKind::DataProtection);
        layers.data_protection.set("api-key", b"only copy").unwrap();
        assert_eq!(secret_of(&*layers.store, "api-key").as_deref(), Some(&b"only copy"[..]));
        assert!(
            layers.data_protection.holds("api-key"),
            "(data protection keychain): expected it kept"
        );
    }

    #[test]
    fn a_failed_replacement_keeps_the_login_item_and_serves_nothing_stale() {
        let layers = layers(KeychainKind::DataProtection);
        layers.data_protection.set("api-key", b"stale").unwrap();
        layers.login.set("api-key", b"newer").unwrap();
        layers.data_protection.fail_writes();
        let error = layers.store.get("api-key").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("(credential replacement of api-key): expected to write the newer entry"),
            "(replacement error): expected it to name the step | received: {error}"
        );
        assert!(layers.login.holds("api-key"), "(login keychain): expected the newer item kept");
    }

    #[test]
    fn set_and_delete_clear_every_older_copy() {
        let layers = layers(KeychainKind::DataProtection);
        layers.login.set("api-key", b"old login").unwrap();
        layers.files.set("api-key", b"old file").unwrap();
        layers.store.set("api-key", b"new").unwrap();
        assert!(
            !layers.login.holds("api-key") && !layers.files.holds("api-key"),
            "(older places after set): expected both emptied"
        );
        assert_eq!(secret_of(&*layers.store, "api-key").as_deref(), Some(&b"new"[..]));

        layers.login.set("api-key", b"old login").unwrap();
        layers.files.set("api-key", b"old file").unwrap();
        assert!(layers.store.delete("api-key").unwrap(), "(delete): expected true");
        assert!(
            !layers.login.holds("api-key")
                && !layers.files.holds("api-key")
                && !layers.data_protection.holds("api-key"),
            "(places after delete): expected all three emptied"
        );
        assert_eq!(secret_of(&*layers.store, "api-key"), None, "(get after delete): expected none");
    }
}
