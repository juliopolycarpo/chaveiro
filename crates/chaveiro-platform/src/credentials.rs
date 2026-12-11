// SPDX-License-Identifier: GPL-3.0-or-later

//! A small store for the few named secrets that must survive a restart, such as the API
//! key and the refresh token.
//!
//! On Windows the secrets go to Credential Manager (`CredentialManagerStore`), which
//! encrypts them with the user's logon credentials; on macOS to the login Keychain
//! (`KeychainStore`), with the files of earlier versions moved over on first use. Elsewhere
//! they are files only the user can read ([`FileCredentialStore`]); the Secret Service over
//! D-Bus is a later step.
//!
//! Only the daemon writes credentials; the CLI and the GUI go through it. Credential
//! Manager loses writes and deletes when several processes change it at once, which two
//! daemons with directories of their own, or a test run beside the user's daemon, still
//! do: `CredentialManagerStore` holds a per-user named mutex around every change and reads
//! each change back before it returns.
//!
//! Names are `[a-z0-9._-]+`, at most [`MAX_NAME_LENGTH`] bytes and not starting with a
//! dot, so a name is always a plain file name. Secrets are at most [`MAX_SECRET_LENGTH`]
//! bytes, the Credential Manager limit, so a secret that fits one store fits the other.

use std::ffi::OsStr;
use std::io;
use std::path::Path;

use chaveiro_core::secret::SecretBytes;
use sha2::{Digest, Sha256};

use crate::paths::System;

// Crate-visible for the scratch directory its tests share with the configuration file's.
pub(crate) mod file;
#[cfg(target_os = "macos")]
mod keychain;
// Built everywhere under test: its logic has no system calls, so Linux and Windows run it.
#[cfg(any(target_os = "macos", test))]
mod migrating;
#[cfg(windows)]
mod windows;

pub use file::FileCredentialStore;
#[cfg(target_os = "macos")]
pub use keychain::KeychainStore;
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
    /// [`MAX_SECRET_LENGTH`], and the system's error when it cannot be written. On
    /// Windows also [`io::ErrorKind::TimedOut`] when another process holds the write
    /// lock too long, and an error naming the entry when the write does not read back.
    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()>;

    /// Removes the secret under `name`. Returns false when there was none.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for an invalid name, and the system's error when
    /// it cannot be removed. On Windows also [`io::ErrorKind::TimedOut`] when another
    /// process holds the write lock too long, and an error naming the entry when it is
    /// still there afterwards.
    fn delete(&self, name: &str) -> io::Result<bool>;
}

/// The one namespace that names credentials as every earlier version did: Credential
/// Manager targets `chaveiro/<name>`, Keychain service `chaveiro`, and Windows Hello keys
/// `chaveiro-quick-unlock-<id>`.
pub const LEGACY_NAMESPACE: &str = chaveiro_core::quick_unlock::LEGACY_NAMESPACE;

/// Hex digits of the hash a derived namespace carries.
const NAMESPACE_DIGITS: usize = 16;

/// Which names the credentials of one instance go under, in the stores the user's profile
/// keeps (Credential Manager, the Keychain) and as Windows Hello keys.
///
/// Those stores are shared by every instance of the user, whatever directories it moved, so
/// a second instance given its own directories needs names of its own too, or it reads,
/// overwrites and deletes the real install's tokens, API key and quick unlock keys.
///
/// With no override this is [`LEGACY_NAMESPACE`], so an existing install finds what it
/// stored. With `CHAVEIRO_STATE_DIR` set, or on Windows `CHAVEIRO_PIPE_PREFIX`, it is
/// `chaveiro-<16 hex>`: a domain-separated SHA-256 of the two overrides, so two instances
/// that differ in either get different names, and the same overrides always give the same
/// one.
///
/// The inputs are the overrides, not the directories they resolve to: the daemon, the
/// command line and the dialog read the same variables, and a directory that does not exist
/// yet (the daemon makes it at start) must not change the name once it does. The state
/// directory is written in one form (no `.` parts, repeated or trailing separators, and on
/// Windows lowercase with `\`), without asking the file system, so `C:/Sandbox/state/` and
/// `c:\sandbox\state` are one instance. The pipe prefix is taken as
/// [`Paths`](crate::paths::Paths) cleans it for the pipe names. Only Windows has a pipe
/// prefix, and `pipe_prefix_override` is ignored elsewhere.
///
/// The names this produces are `[a-z0-9-]`, which Windows Hello keys need.
#[must_use]
pub fn namespace(
    system: System,
    state_dir_override: Option<&OsStr>,
    pipe_prefix_override: Option<&str>,
) -> String {
    let pipe_prefix_override = pipe_prefix_override.filter(|_| system == System::Windows);
    if state_dir_override.is_none() && pipe_prefix_override.is_none() {
        return LEGACY_NAMESPACE.to_owned();
    }
    let mut hash = Sha256::new();
    // Domain separation: no other use of SHA-256 in chaveiro hashes this label first.
    hash.update(b"chaveiro credential namespace v1");
    // Length-prefixed, with a presence byte, so no pair of inputs can read as another.
    for field in [
        state_dir_override.map(|directory| normalized_directory(system, directory)),
        pipe_prefix_override.map(str::to_owned),
    ] {
        match field {
            None => hash.update([0_u8]),
            Some(text) => {
                hash.update([1_u8]);
                hash.update((text.len() as u64).to_be_bytes());
                hash.update(text.as_bytes());
            }
        }
    }
    let digest = hash.finalize();
    let hex: String =
        digest.iter().take(NAMESPACE_DIGITS / 2).map(|b| format!("{b:02x}")).collect();
    format!("{LEGACY_NAMESPACE}-{hex}")
}

/// `directory` with `.` parts and repeated and trailing separators dropped, and on Windows
/// lowercase with `\` for `/`. Lexical on purpose: see [`namespace`].
fn normalized_directory(system: System, directory: &OsStr) -> String {
    let text = directory.to_string_lossy();
    if system == System::Windows {
        // A drive (`c:`) or a share (`server\share`) comes first, so the parts are never
        // empty for the absolute path an override must be.
        let is_separator = |c: char| c == '/' || c == '\\';
        let parts: Vec<&str> =
            text.split(is_separator).filter(|part| !part.is_empty() && *part != ".").collect();
        return parts.join("\\").to_lowercase();
    }
    let parts: Vec<&str> =
        text.split('/').filter(|part| !part.is_empty() && *part != ".").collect();
    format!("/{}", parts.join("/"))
}

/// The store for this system: Credential Manager on Windows, the login Keychain on macOS
/// and files under `<state_dir>/credentials/` elsewhere.
///
/// `namespace` (see [`namespace`]) names the entries on Windows and macOS, where the
/// stores belong to the user and not to the state directory. Files under `state_dir` are
/// the instance's own already, so Linux ignores it.
///
/// On macOS the files an earlier version wrote there move into the Keychain, one entry at
/// a time, when each is first read.
#[must_use]
pub fn default_store(state_dir: &Path, namespace: &str) -> Box<dyn CredentialStore> {
    #[cfg(windows)]
    {
        // Credential Manager keeps the secrets in the user profile, not the state directory.
        let _ = state_dir;
        Box::new(CredentialManagerStore::in_namespace(namespace))
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(migrating::MigratingStore::new(
            KeychainStore::in_namespace(namespace),
            FileCredentialStore::new(state_dir),
        ))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = namespace;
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

    /// A namespace nothing but this test uses, so the store it names holds this test's
    /// entries only, on the systems where the user's own store is shared.
    fn unique_test_namespace(label: &str) -> String {
        format!("chaveiro-test-{}-{label}", unique_test_label())
    }

    #[test]
    fn default_store_keeps_a_secret_until_it_is_deleted() {
        let state_dir = file::tests::ScratchDirectory::new("default-store");
        let store = default_store(state_dir.path(), &unique_test_namespace("default"));
        let name = format!("default-store-test-{}", unique_test_label());
        // Credential Manager is shared with the rest of the system: delete even on failure.
        let _cleanup = DeleteOnDrop { store: &*store, name: &name };
        store.set(&name, b"kept").unwrap();
        assert_eq!(store.get(&name).unwrap().unwrap().expose(), b"kept");
        assert!(store.delete(&name).unwrap());
    }

    /// Where the stores are the user's own (Credential Manager, the Keychain), the state
    /// directory is no help and the namespace alone keeps two instances apart.
    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn default_stores_of_different_namespaces_do_not_see_each_others_entries() {
        let state_dir = file::tests::ScratchDirectory::new("default-store-namespaces");
        let first = default_store(state_dir.path(), &unique_test_namespace("first"));
        let second = default_store(state_dir.path(), &unique_test_namespace("second"));
        let _first = DeleteOnDrop { store: &*first, name: "api-key" };
        let _second = DeleteOnDrop { store: &*second, name: "api-key" };

        first.set("api-key", b"real").unwrap();
        assert!(
            second.get("api-key").unwrap().is_none(),
            "(entry of another namespace): expected None"
        );
        // A logout in the second instance, which has nothing, removes nothing of the first.
        assert!(
            !second.delete("api-key").unwrap(),
            "(delete in the other namespace): expected false"
        );
        assert_eq!(first.get("api-key").unwrap().unwrap().expose(), b"real");
    }

    fn os(text: &str) -> &OsStr {
        OsStr::new(text)
    }

    #[test]
    fn no_override_gives_the_legacy_namespace_on_every_system() {
        for system in [System::Linux, System::MacOs, System::Windows] {
            assert_eq!(namespace(system, None, None), "chaveiro", "({system:?})");
        }
        assert_eq!(LEGACY_NAMESPACE, "chaveiro");
        // The pipe prefix means nothing off Windows, so setting it moves no credentials.
        assert_eq!(namespace(System::Linux, None, Some("sandbox")), "chaveiro");
        assert_eq!(namespace(System::MacOs, None, Some("sandbox")), "chaveiro");
    }

    #[test]
    fn an_override_gives_chaveiro_and_16_hex_digits_that_fit_a_hello_key_name() {
        for (system, state, prefix) in [
            (System::Linux, Some("/srv/state"), None),
            (System::MacOs, Some("/srv/state"), None),
            (System::Windows, Some(r"C:\sandbox\state"), None),
            (System::Windows, None, Some("sandbox")),
            (System::Windows, Some(r"C:\sandbox\state"), Some("sandbox")),
        ] {
            let found = namespace(system, state.map(os), prefix);
            let digits = found.strip_prefix("chaveiro-").unwrap_or_default();
            assert!(
                digits.len() == 16
                    && digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "({system:?} {state:?} {prefix:?}): expected chaveiro-<16 lowercase hex> | \
                 received: {found}"
            );
        }
    }

    #[test]
    fn the_namespace_is_pinned_so_a_sandbox_keeps_finding_its_credentials() {
        // A change here renames every sandbox's credentials: only do it on purpose.
        assert_eq!(
            namespace(System::Windows, Some(os(r"C:\sandbox\state")), Some("sandbox")),
            "chaveiro-f17d65b429037d5c"
        );
    }

    #[test]
    fn instances_that_differ_in_either_override_get_different_namespaces() {
        let both = namespace(System::Windows, Some(os(r"C:\a")), Some("p"));
        let others = [
            namespace(System::Windows, Some(os(r"C:\b")), Some("p")),
            namespace(System::Windows, Some(os(r"C:\a")), Some("q")),
            namespace(System::Windows, Some(os(r"C:\a")), None),
            namespace(System::Windows, None, Some("p")),
        ];
        for other in &others {
            assert_ne!(&both, other, "(namespaces): expected the two to differ");
        }
        // The state directory alone and the prefix alone never read as one another.
        assert_ne!(
            namespace(System::Windows, Some(os("x")), None),
            namespace(System::Windows, None, Some("x"))
        );
    }

    #[test]
    fn the_same_directory_written_two_ways_is_one_namespace() {
        let windows = |directory: &str| namespace(System::Windows, Some(os(directory)), None);
        assert_eq!(windows(r"C:\Sandbox\state"), windows("c:/sandbox/state/"));
        assert_eq!(windows(r"C:\Sandbox\state"), windows(r"c:\sandbox\.\state\\"));
        let unix = |directory: &str| namespace(System::Linux, Some(os(directory)), None);
        assert_eq!(unix("/srv/state"), unix("/srv//state/./"));
        // Case counts on Unix, not on Windows.
        assert_ne!(unix("/srv/State"), unix("/srv/state"));
        assert_ne!(windows(r"C:\sandbox\state"), windows(r"C:\sandbox\state2"));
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
