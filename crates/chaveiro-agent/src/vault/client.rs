// SPDX-License-Identifier: GPL-3.0-or-later

//! The real vault behind [`VaultAccount`]: the client of `chaveiro-vault`, its offline copy
//! in the cache directory and its tokens in the system's credential store.

use std::path::Path;

use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::credentials::{CredentialStore, MAX_SECRET_LENGTH};
use chaveiro_vault::account::{
    Account, AccountError, AccountStatus, SystemClock, SystemRng, TokenStore, TokenStoreError,
    system_rng,
};
use chaveiro_vault::api::{ServerUrl, UreqTransport};
use chaveiro_vault::crypto::CryptoError;
use chaveiro_vault::model::SecretField;
use zeroize::Zeroizing;

use super::{VaultAccount, VaultError, VaultSshKey, VaultState};

/// Most parts one token is stored in: 40 KiB, several times the largest session a server
/// issues.
const MAX_TOKEN_PARTS: usize = 16;

/// The vault client's tokens in the system's credential store.
///
/// A credential holds at most [`MAX_SECRET_LENGTH`] bytes, the limit of Windows Credential
/// Manager, and a session with a long access token is larger. So a token is stored in
/// numbered parts, `vault.<name>.0`, `vault.<name>.1` and so on, behind a first line that
/// says how long the whole is. A token whose parts do not add up to that length was
/// written halfway; it reads as absent, which costs the user a login and nothing else.
pub struct CredentialTokenStore {
    credentials: Box<dyn CredentialStore>,
}

impl std::fmt::Debug for CredentialTokenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialTokenStore").finish_non_exhaustive()
    }
}

impl CredentialTokenStore {
    /// Keeps tokens in `credentials`.
    #[must_use]
    pub fn new(credentials: Box<dyn CredentialStore>) -> Self {
        Self { credentials }
    }

    fn part_name(name: &str, part: usize) -> String {
        format!("vault.{name}.{part}")
    }
}

fn store_error(error: &std::io::Error) -> TokenStoreError {
    TokenStoreError { detail: error.to_string() }
}

impl TokenStore for CredentialTokenStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, TokenStoreError> {
        let mut stored = Zeroizing::new(Vec::new());
        for part in 0..MAX_TOKEN_PARTS {
            let found = self
                .credentials
                .get(&Self::part_name(name, part))
                .map_err(|error| store_error(&error))?;
            let Some(bytes) = found else { break };
            stored.extend_from_slice(bytes.expose());
        }
        // The first line is the length of what follows it.
        let mut lines = stored.splitn(2, |&byte| byte == b'\n');
        let (Some(length_line), Some(value)) = (lines.next(), lines.next()) else {
            return Ok(None);
        };
        let declared =
            std::str::from_utf8(length_line).ok().and_then(|digits| digits.parse::<usize>().ok());
        if declared != Some(value.len()) {
            return Ok(None);
        }
        Ok(Some(Zeroizing::new(value.to_vec())))
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<(), TokenStoreError> {
        let mut framed = Zeroizing::new(format!("{}\n", value.len()).into_bytes());
        framed.extend_from_slice(value);
        let parts: Vec<&[u8]> = framed.chunks(MAX_SECRET_LENGTH).collect();
        if parts.len() > MAX_TOKEN_PARTS {
            return Err(TokenStoreError {
                detail: format!(
                    "(token {name}): expected at most {} bytes | received: {} bytes",
                    MAX_TOKEN_PARTS * MAX_SECRET_LENGTH,
                    framed.len()
                ),
            });
        }
        for (part, bytes) in parts.iter().enumerate() {
            self.credentials
                .set(&Self::part_name(name, part), bytes)
                .map_err(|error| store_error(&error))?;
        }
        // A shorter token than the one before leaves parts behind.
        for part in parts.len()..MAX_TOKEN_PARTS {
            let removed = self
                .credentials
                .delete(&Self::part_name(name, part))
                .map_err(|error| store_error(&error))?;
            if !removed {
                break;
            }
        }
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), TokenStoreError> {
        // Every part is tried, not only up to the first gap: a write that stopped halfway
        // may have left one.
        for part in 0..MAX_TOKEN_PARTS {
            self.credentials
                .delete(&Self::part_name(name, part))
                .map_err(|error| store_error(&error))?;
        }
        Ok(())
    }
}

/// The state of the client's account, in the daemon's terms.
fn vault_state(status: AccountStatus) -> VaultState {
    match status {
        AccountStatus::LoggedOut { reason } => VaultState::LoggedOut { reason },
        AccountStatus::Locked { email, login_required } => {
            VaultState::Locked { email, login_required }
        }
        AccountStatus::Unlocked { email, login_required } => {
            VaultState::Unlocked { email, login_required }
        }
    }
}

/// A client error, in the daemon's terms. The client's errors never carry a secret, so
/// their text can be shown and logged.
fn vault_error(error: &AccountError) -> VaultError {
    match error {
        AccountError::Crypto(CryptoError::WrongPassword) => VaultError::WrongPassword,
        other => VaultError::Unavailable(other.to_string()),
    }
}

/// One account on one server, through the vault client.
pub struct ClientAccount {
    account: Account<UreqTransport, CredentialTokenStore, SystemClock, SystemRng>,
}

impl std::fmt::Debug for ClientAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAccount").field("state", &self.state()).finish_non_exhaustive()
    }
}

impl ClientAccount {
    /// Opens the account of `server` whose offline copy lives in `cache_directory`
    /// (created when missing), with its tokens in `credentials`. Nothing is sent: an
    /// account that was logged in before opens locked.
    ///
    /// # Errors
    ///
    /// [`VaultError::Unavailable`] for a server URL the client refuses, such as plain
    /// HTTP to another machine, and for a cache directory that cannot be created.
    pub fn open(
        server: &str,
        cache_directory: &Path,
        credentials: Box<dyn CredentialStore>,
    ) -> Result<Self, VaultError> {
        let server =
            ServerUrl::parse(server).map_err(|error| VaultError::Unavailable(error.to_string()))?;
        let account = Account::open(
            UreqTransport::new(),
            server,
            cache_directory,
            CredentialTokenStore::new(credentials),
            SystemClock,
            system_rng(),
        )
        .map_err(|error| vault_error(&error))?;
        Ok(Self { account })
    }
}

impl VaultAccount for ClientAccount {
    fn state(&self) -> VaultState {
        vault_state(self.account.status())
    }

    fn ssh_keys(&self) -> Vec<VaultSshKey> {
        // The list is the cleartext index while locked and the decrypted vault after; the
        // policy exists in the decrypted vault only.
        let vault = self.account.vault();
        self.account
            .ssh_keys()
            .into_iter()
            .map(|key| {
                let policy = vault
                    .and_then(|vault| vault.item(&key.id))
                    .and_then(|item| item.ssh_key.as_ref())
                    .map(|ssh_key| ssh_key.policy.clone());
                VaultSshKey { id: key.id, name: key.name, public_key: key.public_key, policy }
            })
            .collect()
    }

    fn unlock(&mut self, password: &str) -> Result<(), VaultError> {
        self.account.unlock(password).map(drop).map_err(|error| vault_error(&error))
    }

    fn verify_password(&self, password: &str) -> Result<(), VaultError> {
        self.account.check_password(password).map_err(|error| vault_error(&error))
    }

    fn lock(&mut self) {
        self.account.lock();
    }

    fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        let vault = self.account.vault().ok_or_else(|| {
            VaultError::Unavailable(
                "(private key): expected an unlocked vault | received: locked".to_owned(),
            )
        })?;
        let text = vault
            .reveal(item_id, SecretField::SshPrivateKey)
            .map_err(|error| VaultError::Unavailable(error.to_string()))?;
        Ok(SecretBytes::new(text.as_bytes().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chaveiro_platform::credentials::FileCredentialStore;

    use super::*;

    /// A private directory for one test, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-agent-vault-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).unwrap();
            Self(directory)
        }

        fn credentials(&self) -> Box<dyn CredentialStore> {
            Box::new(FileCredentialStore::new(&self.0))
        }

        fn tokens(&self) -> CredentialTokenStore {
            CredentialTokenStore::new(self.credentials())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn stored(tokens: &CredentialTokenStore, name: &str) -> Option<Vec<u8>> {
        tokens.get(name).unwrap().map(|value| value.to_vec())
    }

    #[test]
    fn a_token_comes_back_as_it_was_stored_whatever_its_size() {
        let scratch = Scratch::new("token-sizes");
        let tokens = scratch.tokens();
        assert_eq!(stored(&tokens, "session"), None);

        for length in [0, 1, MAX_SECRET_LENGTH - 5, MAX_SECRET_LENGTH, 3 * MAX_SECRET_LENGTH + 17] {
            let value: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
            tokens.set("session", &value).unwrap();
            assert_eq!(
                stored(&tokens, "session").as_deref(),
                Some(value.as_slice()),
                "(token of {length} bytes): expected it back unchanged"
            );
        }
    }

    #[test]
    fn a_shorter_token_leaves_no_part_of_the_longer_one_behind() {
        let scratch = Scratch::new("token-shrinks");
        let tokens = scratch.tokens();
        tokens.set("session", &vec![b'a'; 3 * MAX_SECRET_LENGTH]).unwrap();
        tokens.set("session", b"short").unwrap();

        assert_eq!(stored(&tokens, "session").as_deref(), Some(b"short".as_slice()));
        let credentials = scratch.credentials();
        assert!(credentials.get("vault.session.0").unwrap().is_some());
        for part in 1..4 {
            let name = format!("vault.session.{part}");
            assert!(
                credentials.get(&name).unwrap().is_none(),
                "({name}): expected it removed | received: still stored"
            );
        }
    }

    #[test]
    fn a_token_written_halfway_reads_as_absent() {
        let scratch = Scratch::new("token-torn");
        let tokens = scratch.tokens();
        tokens.set("session", &vec![b'a'; 2 * MAX_SECRET_LENGTH]).unwrap();
        let credentials = scratch.credentials();

        // The last part never made it.
        assert!(credentials.delete("vault.session.2").unwrap());
        assert_eq!(stored(&tokens, "session"), None);

        // Something that is not a token at all.
        credentials.set("vault.session.0", b"no length line").unwrap();
        assert_eq!(stored(&tokens, "session"), None);
        credentials.set("vault.session.0", b"many\nbytes").unwrap();
        assert_eq!(stored(&tokens, "session"), None);
    }

    #[test]
    fn deleting_a_token_removes_every_part_and_tokens_do_not_mix() {
        let scratch = Scratch::new("token-delete");
        let tokens = scratch.tokens();
        tokens.set("session", &vec![b'a'; 2 * MAX_SECRET_LENGTH]).unwrap();
        tokens.set("remember-device", b"device-token").unwrap();

        tokens.delete("session").unwrap();
        tokens.delete("session").unwrap();

        assert_eq!(stored(&tokens, "session"), None);
        assert_eq!(stored(&tokens, "remember-device").as_deref(), Some(b"device-token".as_slice()));
        assert!(scratch.credentials().get("vault.session.1").unwrap().is_none());
    }

    #[test]
    fn a_token_too_large_for_the_store_is_refused_by_name() {
        let scratch = Scratch::new("token-huge");
        let error = scratch
            .tokens()
            .set("session", &vec![0; MAX_TOKEN_PARTS * MAX_SECRET_LENGTH])
            .unwrap_err();
        assert!(
            error.detail.starts_with("(token session): expected at most 40960 bytes | received: "),
            "received: {}",
            error.detail
        );
    }

    #[test]
    fn client_states_and_errors_keep_their_meaning() {
        assert_eq!(
            vault_state(AccountStatus::LoggedOut { reason: Some("why".into()) }),
            VaultState::LoggedOut { reason: Some("why".into()) }
        );
        assert_eq!(
            vault_state(AccountStatus::Locked { email: "a@b.c".into(), login_required: true }),
            VaultState::Locked { email: "a@b.c".into(), login_required: true }
        );
        assert_eq!(
            vault_state(AccountStatus::Unlocked { email: "a@b.c".into(), login_required: false }),
            VaultState::Unlocked { email: "a@b.c".into(), login_required: false }
        );

        assert_eq!(
            vault_error(&AccountError::Crypto(CryptoError::WrongPassword)),
            VaultError::WrongPassword
        );
        let other = vault_error(&AccountError::Cache { detail: "the cache is gone".into() });
        assert!(
            matches!(&other, VaultError::Unavailable(reason) if reason.contains("the cache is gone")),
            "received: {other:?}"
        );
    }

    #[test]
    fn an_account_that_never_logged_in_opens_logged_out_and_serves_nothing() {
        let scratch = Scratch::new("client-logged-out");
        let mut account = ClientAccount::open(
            "https://vault.example.com",
            &scratch.0.join("vault"),
            scratch.credentials(),
        )
        .unwrap();

        assert_eq!(account.state(), VaultState::LoggedOut { reason: None });
        assert!(account.ssh_keys().is_empty());
        assert_eq!(
            account.unlock("anything"),
            Err(VaultError::Unavailable(
                "(unlock): expected the account locked | received: logged out".into()
            ))
        );
        assert_eq!(
            account.verify_password("anything"),
            Err(VaultError::Unavailable(
                "(check password): expected the account locked or unlocked | received: logged out"
                    .into()
            ))
        );
        let no_key = account.ssh_private_key("item-1").map(|_| ());
        assert_eq!(
            no_key,
            Err(VaultError::Unavailable(
                "(private key): expected an unlocked vault | received: locked".into()
            ))
        );
        account.lock();
        assert_eq!(account.state(), VaultState::LoggedOut { reason: None });
        assert!(format!("{account:?}").starts_with("ClientAccount { state: LoggedOut"));
    }

    #[test]
    fn a_server_the_client_refuses_is_named_in_the_error() {
        let scratch = Scratch::new("client-bad-server");
        let error = ClientAccount::open(
            "http://vault.example.com",
            &scratch.0.join("vault"),
            scratch.credentials(),
        )
        .unwrap_err();
        assert!(
            matches!(&error, VaultError::Unavailable(reason) if reason.contains("vault.example.com")),
            "(plain http to another machine): expected a refusal naming the server | received: {error:?}"
        );
    }
}
