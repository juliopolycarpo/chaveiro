// SPDX-License-Identifier: GPL-3.0-or-later

//! One account on one server: login, offline unlock, sync and logout, over an offline
//! cache.
//!
//! An [`Account`] is in one of three states ([`AccountStatus`]):
//!
//! - logged out: no usable cache. A cache that is corrupt, of another format or of
//!   another server also reads as logged out, with the reason;
//! - locked: a cache, no keys in memory. The SSH key list ([`Account::ssh_keys`]) comes
//!   from the cache's cleartext index, which is unauthenticated and carries no policy;
//!   [`Account::unlock`] needs only the master password and no network;
//! - unlocked: the keys and a [`Vault`] in memory. The SSH key list and every key's
//!   policy come from the decrypted vault.
//!
//! Tokens go to a [`TokenStore`]. The master password and the keys derived from it are
//! never stored; the cache holds only what the server sent, plus the index described in
//! the `cache` module documentation, which keeps the **names of SSH key items in
//! cleartext**.
//!
//! Every call blocks. An account is `Send + Sync` and is meant to be owned by one thread
//! or behind a lock. A caller that keeps it behind a lock can sync without holding the
//! lock over the network: [`Account::start_sync`] and [`Account::finish_sync`] are short,
//! and [`SyncTicket::fetch`] between them does not touch the account.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

mod cache;
mod token_store;

use cache::{CacheDir, CacheIndex, CacheProblem, CachedSshKey, FORMAT, uuid_v4};
pub use token_store::{
    Clock, ManualClock, MemoryTokenStore, SystemClock, TokenStore, TokenStoreError,
};

use crate::api::{
    ApiClient, ApiError, Device, DeviceType, HttpTransport, SecondFactor, ServerUrl, Tokens,
};
use crate::crypto::CryptoError;
use crate::crypto::kdf::{Kdf, KdfComparison, KdfShortfall, MasterKey};
use crate::crypto::unlock::{decrypt_user_key, unlock_with_user_key};
use crate::model::wire::{KdfRecord, SyncResponse};
use crate::model::{Vault, VaultError, parse_sync};

/// Token store entry of the login session.
const SESSION: &str = "session";
/// Token store entry of the two-factor remember token.
const REMEMBER: &str = "remember-device";
/// An access token this close to expiry is renewed before use.
const RENEW_MARGIN_SECONDS: u64 = 60;
/// The device name the server lists.
const DEVICE_NAME: &str = "chaveiro";

/// The operating system RNG, for [`Account::open`].
pub type SystemRng = rand_core::UnwrapErr<getrandom::SysRng>;

/// The operating system RNG.
#[must_use]
pub fn system_rng() -> SystemRng {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// What state an account is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountStatus {
    /// No usable cache.
    LoggedOut {
        /// Why, when a cache was there but could not be used.
        reason: Option<String>,
    },
    /// Cached, keys not in memory.
    Locked {
        /// The account email.
        email: String,
        /// Sync needs a new login first (no session, or the server ended it).
        login_required: bool,
    },
    /// Keys in memory.
    Unlocked {
        /// The account email.
        email: String,
        /// Sync needs a new login first.
        login_required: bool,
    },
}

/// Something worth telling the user that did not stop the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccountWarning {
    /// PBKDF2 with fewer iterations than recommended; the user should raise them in the
    /// web vault.
    KdfBelowRecommended {
        /// The account's iteration count.
        iterations: u32,
    },
    /// The KDF settings or the salt changed on the server since the last sync: an upgrade,
    /// or a change the caller accepted with [`KdfChange::AcceptAny`]. The cache now has
    /// the new ones, so the next offline unlock uses them.
    KdfChanged,
}

/// What to do when the server's KDF settings or salt differ from the cached ones in a way
/// that is not an upgrade.
///
/// A server that answers prelogin with a cheaper KDF, or another salt, gets a password
/// hash that is cheaper to brute-force. The default refuses before deriving or sending
/// anything; accept only when the user changed the account's KDF on purpose.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KdfChange {
    /// Refuse weaker settings, another algorithm, or another salt.
    #[default]
    RefuseWeaker,
    /// Accept whatever the server offers above the minimum, with a
    /// [`AccountWarning::KdfChanged`] warning.
    AcceptAny,
}

/// The outcome of a login, unlock or sync.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Warnings, possibly none.
    pub warnings: Vec<AccountWarning>,
}

/// An SSH key item to list, available while locked.
///
/// It has no policy on purpose: while locked it comes from an index anyone with access to
/// the cache directory can edit. The policy is in the decrypted vault only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyEntry {
    /// Item id.
    pub id: String,
    /// Item name.
    pub name: String,
    /// The public key line, when the item has a well-formed one.
    pub public_key: Option<String>,
    /// `SHA256:…`, when the item has a well-formed one.
    pub fingerprint: Option<String>,
}

/// Why an account operation failed. Never carries a password, token or key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccountError {
    /// The server call failed.
    Api(ApiError),
    /// Key derivation or decryption failed; [`CryptoError::WrongPassword`] for a wrong
    /// master password.
    Crypto(CryptoError),
    /// The sync response could not be read.
    Vault(VaultError),
    /// The cache directory could not be read or written.
    Cache {
        /// What went wrong.
        detail: String,
    },
    /// The token store failed.
    TokenStore(TokenStoreError),
    /// The operation needs another state.
    WrongState {
        /// The operation.
        operation: &'static str,
        /// The state it needs.
        expected: &'static str,
        /// The state the account is in.
        received: &'static str,
    },
    /// The session ended or never existed; log in again. The cache and the unlocked
    /// vault, if any, stay usable.
    LoginRequired {
        /// Why.
        reason: String,
    },
    /// Prelogin offered KDF settings below the accepted minimum; nothing was derived or
    /// sent.
    KdfBelowMinimum(KdfShortfall),
    /// The server's KDF settings or salt are weaker than, or differ from, the cached ones
    /// for this account. Nothing was sent. At login, retry with [`KdfChange::AcceptAny`]
    /// only if the account's KDF was changed on purpose; a sync that meets it also marks
    /// the account as needing a login, the only place the change can be accepted.
    KdfDowngrade {
        /// The settings in the cache.
        known: Kdf,
        /// The settings the server offers.
        offered: Kdf,
        /// The salt differs from the cached one.
        salt_changed: bool,
        /// The change came from a sync rather than a login.
        in_sync: bool,
    },
    /// The server names another KDF algorithm than the cached one, which is neither
    /// stronger nor weaker. Nothing was sent. At login, retry with [`KdfChange::AcceptAny`]
    /// only if the account's KDF was changed on purpose; a sync that meets it also marks
    /// the account as needing a login, the only place the change can be accepted.
    KdfAlgorithmChanged {
        /// The settings in the cache.
        known: Kdf,
        /// The settings the server offers.
        offered: Kdf,
        /// The change came from a sync rather than a login.
        in_sync: bool,
    },
    /// The server's answer does not fit this account.
    Inconsistent {
        /// What.
        what: &'static str,
        /// What was expected.
        expected: String,
        /// What arrived.
        received: String,
    },
    /// A sync result reached [`Account::finish_sync`] after the account changed since its
    /// [`Account::start_sync`]; nothing was applied.
    StaleSync {
        /// The user id the sync was started for.
        user_id: String,
        /// What the account is now.
        received: String,
    },
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(error) => error.fmt(f),
            Self::Crypto(error) => error.fmt(f),
            Self::Vault(error) => error.fmt(f),
            Self::Cache { detail } => {
                write!(f, "(cache): expected a writable cache directory | received: {detail}")
            }
            Self::TokenStore(error) => error.fmt(f),
            Self::WrongState { operation, expected, received } => {
                write!(f, "({operation}): expected the account {expected} | received: {received}")
            }
            Self::LoginRequired { reason } => {
                write!(f, "(session): expected a valid login | received: {reason}; log in again")
            }
            Self::KdfBelowMinimum(shortfall) => write!(
                f,
                "{shortfall} in the prelogin KDF; refused before deriving or sending the password hash"
            ),
            Self::KdfDowngrade { known, offered, salt_changed, in_sync } => {
                let salt = if *salt_changed { " with another salt" } else { "" };
                // A sync cannot accept the change; only a new login can.
                let remedy =
                    if *in_sync { "log in again to accept it" } else { "accept the change" };
                write!(
                    f,
                    "(server KDF): expected {known} or stronger, with the cached salt | received: \
                     {offered}{salt}; refused, {remedy} only if the account's KDF was changed \
                     on purpose"
                )
            }
            Self::KdfAlgorithmChanged { known, offered, in_sync } => {
                let remedy = if *in_sync {
                    "log in again to accept it"
                } else {
                    "retry the login accepting any KDF change to accept it"
                };
                write!(
                    f,
                    "(server KDF algorithm): expected {known} | received: {offered}; refused, \
                     another algorithm is not comparable; {remedy}, only if the account's KDF \
                     was changed on purpose"
                )
            }
            Self::Inconsistent { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
            Self::StaleSync { user_id, received } => write!(
                f,
                "(sync result): expected the account of user id {user_id} unchanged since the \
                 sync started | received: {received}; nothing applied, sync again"
            ),
        }
    }
}

impl std::error::Error for AccountError {}

impl From<ApiError> for AccountError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::KdfBelowMinimum(shortfall) => Self::KdfBelowMinimum(shortfall),
            other => Self::Api(other),
        }
    }
}

impl From<CryptoError> for AccountError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl From<VaultError> for AccountError {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<TokenStoreError> for AccountError {
    fn from(error: TokenStoreError) -> Self {
        Self::TokenStore(error)
    }
}

impl From<std::io::Error> for AccountError {
    fn from(error: std::io::Error) -> Self {
        Self::Cache { detail: error.to_string() }
    }
}

/// The login session as kept in the token store.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Session {
    access_token: Zeroizing<String>,
    expires_at: u64,
    refresh_token: Option<Zeroizing<String>>,
    /// Set for API key logins, which get no refresh token and log in again instead.
    client_id: Option<String>,
    client_secret: Option<Zeroizing<String>>,
}

impl Session {
    fn new(tokens: Tokens, now: u64, api_key: Option<(&str, &str)>) -> Self {
        Self {
            access_token: tokens.access_token,
            expires_at: now.saturating_add(tokens.expires_in),
            refresh_token: tokens.refresh_token,
            client_id: api_key.map(|(id, _)| id.to_owned()),
            client_secret: api_key.map(|(_, secret)| Zeroizing::new(secret.to_owned())),
        }
    }

    /// An upper bound on the length of the session's JSON: JSON writes a byte as at most
    /// six (`\u00XX`), and the names, punctuation and expiry take less than 256.
    fn json_capacity(&self) -> usize {
        let text_lengths = [
            Some(self.access_token.len()),
            self.refresh_token.as_ref().map(|token| token.len()),
            self.client_id.as_ref().map(String::len),
            self.client_secret.as_ref().map(|secret| secret.len()),
        ];
        let total: usize = text_lengths.into_iter().flatten().sum();
        total.saturating_mul(6).saturating_add(256)
    }

    /// The session as JSON in a zeroizing buffer sized up front: a buffer that grew would
    /// leave an unwiped copy of the tokens behind.
    fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, AccountError> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.json_capacity()));
        serde_json::to_writer(&mut *bytes, self)
            .map_err(|error| AccountError::Cache { detail: error.to_string() })?;
        Ok(bytes)
    }
}

enum State {
    LoggedOut { reason: Option<String> },
    Locked { index: CacheIndex, login_required: bool },
    Unlocked { index: CacheIndex, vault: Box<Vault>, login_required: bool },
}

impl State {
    fn name(&self) -> &'static str {
        match self {
            Self::LoggedOut { .. } => "logged out",
            Self::Locked { .. } => "locked",
            Self::Unlocked { .. } => "unlocked",
        }
    }
}

/// One account on one server, with its cache directory, token store, clock and RNG.
///
/// One process owns a cache directory: in practice the daemon. There is no lock file, so
/// two processes, or two `Account`s in one process, that log in or sync over the same
/// directory race: each replaces the index and removes the sync files the other wrote.
pub struct Account<T, S, C, R> {
    /// Shared with the [`SyncTicket`]s, which use it without the account.
    client: Arc<ApiClient<T>>,
    tokens: S,
    clock: C,
    rng: R,
    cache: CacheDir,
    state: State,
    /// Changes, to a value unique in the process, whenever the state or the stored session
    /// does. A sync result fetched under another generation is stale.
    generation: u64,
    /// Changes whenever the stored session is written or deleted. A stale sync result
    /// whose session is still the stored one may keep the tokens it renewed.
    session_generation: u64,
}

/// A generation no other account state in this process had.
fn next_generation() -> u64 {
    static LAST_GENERATION: AtomicU64 = AtomicU64::new(0);
    LAST_GENERATION.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

impl<T, S, C, R> fmt::Debug for Account<T, S, C, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("client", &self.client)
            .field("state", &self.state.name())
            .finish_non_exhaustive()
    }
}

impl<T, S, C, R> Account<T, S, C, R>
where
    T: HttpTransport,
    S: TokenStore,
    C: Clock,
    R: CryptoRng,
{
    /// Opens the account cached in `cache_dir` (created when missing) for `server`.
    ///
    /// A cache that cannot be used, or that belongs to another server, makes the account
    /// logged out with the reason in [`Account::status`]; it is replaced at the next
    /// login.
    ///
    /// # Errors
    /// [`AccountError::Cache`] when the directory cannot be created or the device id not
    /// written.
    pub fn open(
        transport: T,
        server: ServerUrl,
        cache_dir: &Path,
        tokens: S,
        clock: C,
        mut rng: R,
    ) -> Result<Self, AccountError> {
        let cache = CacheDir::open(cache_dir)?;
        let identifier = cache.device_id(|| {
            let mut bytes = [0u8; 16];
            rng.fill_bytes(&mut bytes);
            uuid_v4(bytes)
        })?;
        let state = match cache.load() {
            Err(CacheProblem::Empty) => State::LoggedOut { reason: None },
            Err(CacheProblem::Unusable(reason)) => State::LoggedOut { reason: Some(reason) },
            Ok((index, _)) if index.server != server.as_str() => State::LoggedOut {
                reason: Some(format!(
                    "(cache server): expected {} | received: {}",
                    server.as_str(),
                    index.server
                )),
            },
            Ok((index, _)) => {
                let login_required = !matches!(tokens.get(SESSION), Ok(Some(_)));
                State::Locked { index, login_required }
            }
        };
        let device =
            Device { identifier, name: DEVICE_NAME.to_owned(), device_type: DeviceType::current() };
        Ok(Self {
            client: Arc::new(ApiClient::new(transport, server, device)),
            tokens,
            clock,
            rng,
            cache,
            state,
            generation: next_generation(),
            session_generation: next_generation(),
        })
    }

    /// The current state.
    #[must_use]
    pub fn status(&self) -> AccountStatus {
        match &self.state {
            State::LoggedOut { reason } => AccountStatus::LoggedOut { reason: reason.clone() },
            State::Locked { index, login_required } => AccountStatus::Locked {
                email: index.email.clone(),
                login_required: *login_required,
            },
            State::Unlocked { index, login_required, .. } => AccountStatus::Unlocked {
                email: index.email.clone(),
                login_required: *login_required,
            },
        }
    }

    /// When the offline copy last came from the server, in Unix seconds: the login or the
    /// latest sync. `None` when logged out.
    #[must_use]
    pub fn last_sync(&self) -> Option<u64> {
        match &self.state {
            State::LoggedOut { .. } => None,
            State::Locked { index, .. } | State::Unlocked { index, .. } => Some(index.last_sync),
        }
    }

    /// The device this installation logs in as.
    #[must_use]
    pub fn device(&self) -> &Device {
        self.client.device()
    }

    /// The unlocked vault.
    #[must_use]
    pub fn vault(&self) -> Option<&Vault> {
        match &self.state {
            State::Unlocked { vault, .. } => Some(vault),
            _ => None,
        }
    }

    /// The SSH key items to list, empty when logged out.
    ///
    /// While locked they come from the cache's cleartext index, which any process that can
    /// write the cache directory can edit: good for listing public keys, never for
    /// deciding anything. Once unlocked they come from the decrypted vault. The entries
    /// carry no policy either way; the policy of a key is in its
    /// [`crate::model::SshKeySummary`], from [`Account::vault`].
    #[must_use]
    pub fn ssh_keys(&self) -> Vec<SshKeyEntry> {
        let index = match &self.state {
            State::LoggedOut { .. } => return Vec::new(),
            State::Locked { index, .. } | State::Unlocked { index, .. } => index,
        };
        index
            .ssh_keys
            .iter()
            .map(|key| SshKeyEntry {
                id: key.id.clone(),
                name: key.name.clone(),
                public_key: key.public_key.clone(),
                fingerprint: key.fingerprint.clone(),
            })
            .collect()
    }

    /// Asks the server to email a two-factor code, after a login answered
    /// [`ApiError::TwoFactorRequired`] with the email provider.
    ///
    /// The request carries the password hash, so the prelogin KDF is checked as in
    /// [`Account::login_with_password`] first.
    ///
    /// # Errors
    /// As the prelogin and email calls; [`AccountError::KdfBelowMinimum`],
    /// [`AccountError::KdfDowngrade`] and [`AccountError::KdfAlgorithmChanged`] as for a
    /// login.
    pub fn send_two_factor_email(
        &self,
        email: &str,
        password: &str,
        kdf_change: KdfChange,
    ) -> Result<(), AccountError> {
        let (kdf, salt, _) = self.checked_prelogin(email, kdf_change)?;
        let master_key = MasterKey::derive(password, &salt, &kdf)?;
        let hash = master_key.server_password_hash(password);
        Ok(self.client.send_email_login_code(email, &hash)?)
    }

    /// Prelogin, refused when it offers less than the minimum or, against a cached index
    /// of the same account, a downgrade. Returns the KDF, the salt and the warnings about
    /// them.
    fn checked_prelogin(
        &self,
        email: &str,
        kdf_change: KdfChange,
    ) -> Result<(Kdf, String, Vec<AccountWarning>), AccountError> {
        let prelogin = self.client.prelogin(email)?;
        let salt = prelogin.salt.unwrap_or_else(|| email.to_owned());
        let known = self.known_kdf(|index| same_email(&index.email, email));
        let changed = check_kdf_change(known, prelogin.kdf, &salt, kdf_change)?;
        // The prelogin KDF is the one that protects the hash on the wire.
        Ok((prelogin.kdf, salt, kdf_warnings(prelogin.kdf, changed)))
    }

    /// The KDF and salt of the cached index, when there is one, it is valid and `matches`
    /// says it belongs to the same account.
    fn known_kdf(&self, matches: impl Fn(&CacheIndex) -> bool) -> Option<(Kdf, String)> {
        match &self.state {
            State::Locked { index, .. } | State::Unlocked { index, .. } if matches(index) => {
                // An index whose KDF does not validate gives no reference to compare with.
                index.kdf.to_kdf().ok().map(|kdf| (kdf, index.salt.clone()))
            }
            _ => None,
        }
    }

    /// Logs in with email and master password, syncs, unlocks and replaces the cache.
    ///
    /// Without `second_factor`, a remember token from an earlier login is sent when there
    /// is one; if the server no longer accepts it, it is deleted and the error is
    /// [`ApiError::TwoFactorRequired`] as usual.
    ///
    /// Before anything is derived or sent, the prelogin KDF is checked: below the minimum
    /// it is refused, and when the cache holds this account, settings weaker than the
    /// cached ones, another algorithm or another salt are refused unless `kdf_change`
    /// accepts them. Stronger settings of the same algorithm with the same salt pass with
    /// [`AccountWarning::KdfChanged`].
    ///
    /// # Errors
    /// [`ApiError::WrongCredentials`], [`ApiError::TwoFactorRequired`] and the other
    /// server errors; [`AccountError::KdfBelowMinimum`], [`AccountError::KdfDowngrade`] and
    /// [`AccountError::KdfAlgorithmChanged`] for a refused KDF; [`AccountError::Inconsistent`] when the sync names another KDF
    /// than prelogin did; [`CryptoError::WrongPassword`] if the server accepts the password
    /// but the user key does not decrypt; cache and token store failures.
    pub fn login_with_password(
        &mut self,
        email: &str,
        password: &str,
        second_factor: Option<SecondFactor>,
        kdf_change: KdfChange,
    ) -> Result<Report, AccountError> {
        let (kdf, salt, warnings) = self.checked_prelogin(email, kdf_change)?;
        let master_key = MasterKey::derive(password, &salt, &kdf)?;
        let hash = master_key.server_password_hash(password);

        let remembered = match second_factor {
            Some(_) => None,
            None => self
                .tokens
                .get(REMEMBER)?
                .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
                .map(|token| SecondFactor::RememberToken(Zeroizing::new(token))),
        };
        let used_remembered = remembered.is_some();
        let factor = second_factor.or(remembered);
        let tokens = match self.client.login_with_password(email, &hash, factor.as_ref()) {
            Err(error @ ApiError::TwoFactorRequired { .. }) if used_remembered => {
                self.tokens.delete(REMEMBER)?;
                return Err(error.into());
            }
            result => result?,
        };
        if let Some(token) = &tokens.remember_token {
            self.tokens.set(REMEMBER, token.as_bytes())?;
        }
        let session = Session::new(tokens, self.clock.now_unix(), None);
        self.finish_login(&session, Login::Password { master_key, kdf, salt, warnings }, password)
    }

    /// Logs in with a personal API key, then unlocks with the master password, syncs and
    /// replaces the cache. The key is kept in the token store: API key sessions have no
    /// refresh token, so an expired one logs in again with it.
    ///
    /// No password hash is sent, but the KDF of the sync is checked against the cache as
    /// in [`Account::login_with_password`]: a weaker one cached now would make the next
    /// password login accept it.
    ///
    /// # Errors
    /// As [`Account::login_with_password`].
    pub fn login_with_api_key(
        &mut self,
        client_id: &str,
        client_secret: &str,
        password: &str,
        kdf_change: KdfChange,
    ) -> Result<Report, AccountError> {
        let tokens = self.client.login_with_api_key(client_id, client_secret)?;
        let session = Session::new(tokens, self.clock.now_unix(), Some((client_id, client_secret)));
        self.finish_login(&session, Login::ApiKey { kdf_change }, password)
    }

    /// Unlocks from the cache, without the network.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`] for a wrong password; [`AccountError::WrongState`]
    /// unless locked; [`AccountError::Cache`] when the cache became unusable, which also
    /// logs the account out with the reason.
    pub fn unlock(&mut self, password: &str) -> Result<Report, AccountError> {
        let State::Locked { login_required, .. } = self.state else {
            return Err(self.wrong_state("unlock", "locked"));
        };
        let (mut index, sync) = match self.cache.load() {
            Ok(loaded) => loaded,
            Err(CacheProblem::Empty) => {
                self.set_state(State::LoggedOut { reason: None });
                return Err(AccountError::Cache { detail: "the cache is gone".into() });
            }
            Err(CacheProblem::Unusable(reason)) => {
                self.set_state(State::LoggedOut { reason: Some(reason.clone()) });
                return Err(AccountError::Cache { detail: reason });
            }
        };
        let kdf = index.kdf.to_kdf()?;
        let master_key = MasterKey::derive(password, &index.salt, &kdf)?;
        let user_key = decrypt_user_key(&master_key, &index.wrapped_user_key)?;
        let account = unlock_with_user_key(user_key, &index.account_keys.as_wrapped())?;
        let vault = Vault::from_sync_json(&sync, account, &mut self.rng)?;
        // The index is cleartext anyone with access to the directory can edit; once the
        // vault is decrypted and authenticated, the key list comes from it instead.
        index.ssh_keys = ssh_index(&vault);
        self.set_state(State::Unlocked { index, vault: Box::new(vault), login_required });
        Ok(Report { warnings: kdf_warnings(kdf, false) })
    }

    /// Checks `password` against the account and changes nothing: the proof that the user
    /// is present when a key asks for the master password while the vault is unlocked.
    ///
    /// It derives the master key and opens the wrapped user key as an unlock does, so it
    /// costs one KDF run.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`] for a wrong password; [`AccountError::WrongState`]
    /// when logged out.
    pub fn check_password(&self, password: &str) -> Result<(), AccountError> {
        let index = match &self.state {
            State::LoggedOut { .. } => {
                return Err(self.wrong_state("check password", "locked or unlocked"));
            }
            State::Locked { index, .. } | State::Unlocked { index, .. } => index,
        };
        let kdf = index.kdf.to_kdf()?;
        let master_key = MasterKey::derive(password, &index.salt, &kdf)?;
        decrypt_user_key(&master_key, &index.wrapped_user_key)?;
        Ok(())
    }

    /// Drops the keys and the vault. Locking a locked or logged-out account does nothing.
    pub fn lock(&mut self) {
        let state = std::mem::replace(&mut self.state, State::LoggedOut { reason: None });
        self.state = match state {
            State::Unlocked { index, login_required, .. } => {
                self.generation = next_generation();
                State::Locked { index, login_required }
            }
            other => other,
        };
    }

    /// Fetches the vault, checks it against the unlocked keys and replaces the cache.
    ///
    /// Renews the access token when it is about to expire, and once more when the server
    /// answers 401. A security stamp change (password change, "log out all sessions")
    /// deletes the session and locks the account. A user key that no longer opens the
    /// account keys locks it too.
    ///
    /// # Errors
    /// [`AccountError::LoginRequired`] when the session cannot be renewed or the server
    /// ended it; [`AccountError::WrongState`] unless unlocked; [`AccountError::Inconsistent`]
    /// when the sync names another user id, or another email under the same security
    /// stamp; [`AccountError::KdfDowngrade`] for a weaker KDF or another salt, and
    /// [`AccountError::KdfAlgorithmChanged`] for another algorithm, both of which also
    /// mark the account as needing a login; server, cache and token store failures. All of these
    /// leave the cache as it was.
    ///
    /// This is [`Account::start_sync`], [`SyncTicket::fetch`] and [`Account::finish_sync`]
    /// in a row, holding the account throughout; split them to keep it free during the
    /// network calls.
    pub fn sync(&mut self) -> Result<Report, AccountError> {
        let fetched = self.start_sync()?.fetch();
        self.finish_sync(fetched)
    }

    /// Takes what a sync needs from the account: the client, the stored session and the
    /// account's generation. Run [`SyncTicket::fetch`] on the ticket, without the account,
    /// then hand the result to [`Account::finish_sync`].
    ///
    /// # Errors
    /// [`AccountError::WrongState`] unless unlocked; [`AccountError::LoginRequired`] when
    /// there is no stored session, which also marks the account as needing a login; token
    /// store failures.
    pub fn start_sync(&mut self) -> Result<SyncTicket<T>, AccountError> {
        let State::Unlocked { index, .. } = &self.state else {
            return Err(self.wrong_state("sync", "unlocked"));
        };
        let user_id = index.user_id.clone();
        let session = match self.tokens.get(SESSION)? {
            Some(bytes) => serde_json::from_slice::<Session>(&bytes).ok(),
            None => None,
        }
        .ok_or_else(|| self.require_login("no stored session"))?;
        Ok(SyncTicket {
            client: Arc::clone(&self.client),
            session,
            now: self.clock.now_unix(),
            origin: SyncOrigin {
                generation: self.generation,
                session_generation: self.session_generation,
                user_id,
            },
        })
    }

    /// Applies a sync fetched by [`SyncTicket::fetch`]: persists a renewed session, ends a
    /// session the server ended, or checks the vault against the unlocked keys and
    /// replaces the cache, all as [`Account::sync`] does.
    ///
    /// A result whose ticket was taken before the account last changed (locked, logged
    /// out, logged in again, synced, or anything else) is refused and changes nothing of
    /// the vault; sync again. Tokens it renewed are still kept when the stored session is
    /// the one they renewed, as after a lock: a server that rotates refresh tokens no
    /// longer accepts the stored one, and dropping the new one would cost a login.
    ///
    /// # Errors
    /// [`AccountError::StaleSync`] for such a result; otherwise as [`Account::sync`].
    pub fn finish_sync(&mut self, fetched: FetchedSync) -> Result<Report, AccountError> {
        let FetchedSync { origin, renewed, outcome } = fetched;
        if let Err(stale) = self.check_sync_origin(&origin) {
            // A session the server ended is not ended here: the next sync finds out.
            if origin.session_generation == self.session_generation
                && !matches!(outcome, SyncFetchOutcome::SessionEnded { .. })
                && let Some(session) = &renewed
            {
                self.save_session(session)?;
            }
            return Err(stale);
        }
        match outcome {
            // The renewed session, if any, is deleted with the rest.
            SyncFetchOutcome::SessionEnded { reason } => Err(self.end_session(reason)),
            SyncFetchOutcome::Failed(error) => {
                if let Some(session) = &renewed {
                    self.save_session(session)?;
                }
                Err(*error)
            }
            SyncFetchOutcome::Fetched { bytes, sync } => {
                if let Some(session) = &renewed {
                    self.save_session(session)?;
                }
                self.apply_sync_response(&bytes, *sync)
            }
        }
    }

    /// Refuses a sync result fetched for another generation of the account.
    fn check_sync_origin(&self, origin: &SyncOrigin) -> Result<(), AccountError> {
        if origin.generation == self.generation {
            return Ok(());
        }
        let received = match &self.state {
            State::LoggedOut { .. } => "the account logged out".to_owned(),
            State::Locked { index, .. } | State::Unlocked { index, .. }
                if index.user_id != origin.user_id =>
            {
                format!("the account of user id {}", index.user_id)
            }
            state => format!("the account {}, changed since", state.name()),
        };
        Err(AccountError::StaleSync { user_id: origin.user_id.clone(), received })
    }

    /// The checks and the cache replacement of a sync, on a fetched and parsed response.
    fn apply_sync_response(
        &mut self,
        bytes: &[u8],
        sync: SyncResponse,
    ) -> Result<Report, AccountError> {
        let State::Unlocked { index, vault, .. } = &self.state else {
            return Err(self.wrong_state("sync", "unlocked"));
        };
        let user_key = vault.account().user_key().duplicate();
        let old = index.clone();
        if sync.profile.id != old.user_id {
            return Err(AccountError::Inconsistent {
                what: "sync profile id",
                expected: old.user_id,
                received: sync.profile.id.clone(),
            });
        }
        if old.security_stamp.is_some() && sync.profile.security_stamp != old.security_stamp {
            let error = self.end_session("the security stamp changed");
            self.lock();
            return Err(error);
        }
        // The cached email is the key a later login looks the cached KDF up by; another
        // email cached here would switch the downgrade check off. A real email change
        // rotates the security stamp, handled above, so one under the same stamp is not
        // believed.
        if !same_email(&sync.profile.email, &old.email) {
            return Err(AccountError::Inconsistent {
                what: "sync profile email",
                expected: format!("{} under an unchanged security stamp", old.email),
                received: sync.profile.email.clone(),
            });
        }
        let (kdf_record, salt, wrapped_user_key) = match sync.master_password_unlock() {
            Some(unlock) => unlock,
            None => (
                old.kdf,
                old.salt.clone(),
                sync.profile.key.clone().unwrap_or(old.wrapped_user_key),
            ),
        };
        let kdf = kdf_record.to_kdf()?;
        // A weaker KDF cached now would be the reference the next login compares prelogin
        // with, so it is refused here too; a login that accepts the change replaces it.
        let known = old.kdf.to_kdf().ok().map(|known| (known, old.salt.clone()));
        let kdf_changed = match check_kdf_change(known, kdf, &salt, KdfChange::RefuseWeaker) {
            Ok(changed) => changed,
            // A sync has no way to accept the change; a login does, so it asks for one.
            Err(AccountError::KdfAlgorithmChanged { known, offered, .. }) => {
                self.mark_login_required();
                return Err(AccountError::KdfAlgorithmChanged { known, offered, in_sync: true });
            }
            Err(AccountError::KdfDowngrade { known, offered, salt_changed, .. }) => {
                self.mark_login_required();
                return Err(AccountError::KdfDowngrade {
                    known,
                    offered,
                    salt_changed,
                    in_sync: true,
                });
            }
            Err(error) => return Err(error),
        };
        let account =
            match unlock_with_user_key(user_key, &sync.profile.account_key_record().as_wrapped()) {
                Ok(account) => account,
                Err(error) => {
                    self.lock();
                    return Err(error.into());
                }
            };
        let mut new_index = index_from_sync(
            self.client.server(),
            &sync,
            kdf_record,
            salt,
            wrapped_user_key,
            self.clock.now_unix(),
        );
        let vault = Vault::from_sync(sync, account, &mut self.rng);
        new_index.ssh_keys = ssh_index(&vault);
        self.cache.store(&mut new_index, bytes)?;
        self.set_state(State::Unlocked {
            index: new_index,
            vault: Box::new(vault),
            login_required: false,
        });
        Ok(Report { warnings: kdf_warnings(kdf, kdf_changed) })
    }

    /// Deletes the cache (except the device id) and the stored tokens.
    ///
    /// # Errors
    /// The first cache or token store failure; the rest is still attempted and the
    /// account is logged out either way.
    pub fn logout(&mut self) -> Result<(), AccountError> {
        self.set_state(State::LoggedOut { reason: None });
        self.session_generation = next_generation();
        let results = [
            self.tokens.delete(SESSION).map_err(AccountError::from),
            self.tokens.delete(REMEMBER).map_err(AccountError::from),
            self.cache.clear().map_err(AccountError::from),
        ];
        results.into_iter().collect()
    }

    fn finish_login(
        &mut self,
        session: &Session,
        login: Login,
        password: &str,
    ) -> Result<Report, AccountError> {
        let bytes = self.client.sync(&session.access_token)?;
        let sync = parse_sync(&bytes)?;
        let (kdf_record, salt, wrapped_user_key) = match sync.master_password_unlock() {
            Some(unlock) => unlock,
            None => {
                let wrapped =
                    sync.profile.key.clone().ok_or_else(|| AccountError::Inconsistent {
                        what: "sync profile key",
                        expected: "the master-key-wrapped user key".into(),
                        received: "none".into(),
                    })?;
                let (kdf, salt) = match &login {
                    Login::Password { kdf, salt, .. } => (*kdf, salt.clone()),
                    Login::ApiKey { .. } => {
                        let answer = self.client.prelogin(&sync.profile.email)?;
                        (answer.kdf, answer.salt.unwrap_or_else(|| sync.profile.email.clone()))
                    }
                };
                (KdfRecord::from_kdf(kdf), salt, wrapped)
            }
        };
        let kdf = kdf_record.to_kdf()?;
        let (master_key, warnings) = match login {
            Login::Password { master_key, kdf: used_kdf, salt: used_salt, warnings } => {
                // The hash already went out under the prelogin KDF. A sync that names
                // another one means the server told two stories; re-deriving with the
                // second would hide that.
                if used_kdf != kdf || !same_salt(&used_salt, &salt) {
                    let salt_note =
                        if same_salt(&used_salt, &salt) { "" } else { ", another salt" };
                    return Err(AccountError::Inconsistent {
                        what: "sync KDF",
                        expected: format!("the KDF and salt prelogin offered ({used_kdf})"),
                        received: format!(
                            "{kdf}{salt_note}; the server gave two different answers"
                        ),
                    });
                }
                (master_key, warnings)
            }
            Login::ApiKey { kdf_change } => {
                let known = self.known_kdf(|index| index.user_id == sync.profile.id);
                let changed = check_kdf_change(known, kdf, &salt, kdf_change)?;
                (MasterKey::derive(password, &salt, &kdf)?, kdf_warnings(kdf, changed))
            }
        };
        let user_key = decrypt_user_key(&master_key, &wrapped_user_key)?;
        let account =
            unlock_with_user_key(user_key, &sync.profile.account_key_record().as_wrapped())?;
        let mut index = index_from_sync(
            self.client.server(),
            &sync,
            kdf_record,
            salt,
            wrapped_user_key,
            self.clock.now_unix(),
        );
        let vault = Vault::from_sync(sync, account, &mut self.rng);
        index.ssh_keys = ssh_index(&vault);
        self.cache.store(&mut index, &bytes)?;
        self.save_session(session)?;
        self.set_state(State::Unlocked { index, vault: Box::new(vault), login_required: false });
        Ok(Report { warnings })
    }

    /// Replaces the state; any sync fetched before is stale from now on.
    fn set_state(&mut self, state: State) {
        self.state = state;
        self.generation = next_generation();
    }

    fn save_session(&mut self, session: &Session) -> Result<(), AccountError> {
        // Another sync in flight carries the session this one replaces.
        self.generation = next_generation();
        self.session_generation = next_generation();
        Ok(self.tokens.set(SESSION, &session.to_json()?)?)
    }

    /// Deletes the session and marks the account as needing a login.
    fn end_session(&mut self, reason: &str) -> AccountError {
        self.generation = next_generation();
        self.session_generation = next_generation();
        // The session is unusable anyway; a store that fails to delete it changes nothing.
        let _ = self.tokens.delete(SESSION);
        self.require_login(reason)
    }

    fn require_login(&mut self, reason: &str) -> AccountError {
        self.mark_login_required();
        AccountError::LoginRequired { reason: reason.to_owned() }
    }

    /// Makes [`Account::status`] report that a login is needed; the session is kept.
    fn mark_login_required(&mut self) {
        if let State::Locked { login_required, .. } | State::Unlocked { login_required, .. } =
            &mut self.state
        {
            *login_required = true;
            self.generation = next_generation();
        }
    }

    fn wrong_state(&self, operation: &'static str, expected: &'static str) -> AccountError {
        AccountError::WrongState { operation, expected, received: self.state.name() }
    }
}

/// Which account, at which point, a sync was started on.
struct SyncOrigin {
    generation: u64,
    /// The generation of the stored session the ticket took its copy of.
    session_generation: u64,
    user_id: String,
}

/// What a sync needs for its network calls, taken from the account by
/// [`Account::start_sync`]. [`SyncTicket::fetch`] runs them without the account.
///
/// It holds the session's tokens, wiped when it is dropped.
pub struct SyncTicket<T> {
    client: Arc<ApiClient<T>>,
    session: Session,
    /// The clock when the ticket was taken; the session expiry is checked and renewed
    /// against it.
    now: u64,
    origin: SyncOrigin,
}

impl<T> fmt::Debug for SyncTicket<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncTicket")
            .field("client", &self.client)
            .field("user_id", &self.origin.user_id)
            .finish_non_exhaustive()
    }
}

impl<T: HttpTransport> SyncTicket<T> {
    /// Fetches the vault: renews the access token when it is about to expire, calls
    /// `GET /sync`, and after a 401 renews once and calls it again. It parses the answer
    /// but decrypts nothing, and touches neither the account nor the token store; what
    /// happened, a renewed session included, goes to [`Account::finish_sync`].
    #[must_use]
    pub fn fetch(self) -> FetchedSync {
        let Self { client, mut session, now, origin } = self;
        let mut renewed = false;
        let outcome = fetch_sync(&client, &mut session, now, &mut renewed);
        FetchedSync { origin, renewed: renewed.then_some(session), outcome }
    }
}

/// The result of [`SyncTicket::fetch`], to hand to [`Account::finish_sync`].
///
/// It holds the session's tokens when they were renewed, wiped when it is dropped.
pub struct FetchedSync {
    origin: SyncOrigin,
    /// The session with a new access token, to persist.
    renewed: Option<Session>,
    outcome: SyncFetchOutcome,
}

impl fmt::Debug for FetchedSync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let outcome = match &self.outcome {
            SyncFetchOutcome::Fetched { .. } => "fetched",
            SyncFetchOutcome::SessionEnded { .. } => "session ended",
            SyncFetchOutcome::Failed(_) => "failed",
        };
        f.debug_struct("FetchedSync")
            .field("user_id", &self.origin.user_id)
            .field("renewed", &self.renewed.is_some())
            .field("outcome", &outcome)
            .finish_non_exhaustive()
    }
}

enum SyncFetchOutcome {
    /// The raw answer, for the cache, and its parse.
    Fetched {
        bytes: Zeroizing<Vec<u8>>,
        sync: Box<SyncResponse>,
    },
    /// The server refused the session or its renewal; the session must be ended.
    SessionEnded {
        reason: &'static str,
    },
    Failed(Box<AccountError>),
}

/// The network part of a sync. Sets `renewed` when `session` got a new access token.
fn fetch_sync<T: HttpTransport>(
    client: &ApiClient<T>,
    session: &mut Session,
    now: u64,
    renewed: &mut bool,
) -> SyncFetchOutcome {
    let failed = |error: AccountError| SyncFetchOutcome::Failed(Box::new(error));
    if session.expires_at <= now.saturating_add(RENEW_MARGIN_SECONDS) {
        if let Err(outcome) = renew_session(client, session, now) {
            return outcome;
        }
        *renewed = true;
    }
    let bytes = match client.sync(&session.access_token) {
        Err(ApiError::Unauthorized) => {
            if let Err(outcome) = renew_session(client, session, now) {
                return outcome;
            }
            *renewed = true;
            match client.sync(&session.access_token) {
                Err(ApiError::Unauthorized) => {
                    return SyncFetchOutcome::SessionEnded {
                        reason: "the server refused a fresh access token",
                    };
                }
                Err(error) => return failed(error.into()),
                Ok(bytes) => bytes,
            }
        }
        Err(error) => return failed(error.into()),
        Ok(bytes) => bytes,
    };
    match parse_sync(&bytes) {
        Ok(sync) => SyncFetchOutcome::Fetched { bytes, sync: Box::new(sync) },
        Err(error) => failed(error.into()),
    }
}

/// Gets `session` a new access token with its refresh token, or its API key.
///
/// # Errors
/// The outcome to report instead: the session ended, or another failure.
fn renew_session<T: HttpTransport>(
    client: &ApiClient<T>,
    session: &mut Session,
    now: u64,
) -> Result<(), SyncFetchOutcome> {
    let result = match (&session.refresh_token, &session.client_id, &session.client_secret) {
        (Some(refresh), _, _) => client.refresh(refresh),
        (None, Some(id), Some(secret)) => client.login_with_api_key(id, secret),
        _ => {
            return Err(SyncFetchOutcome::SessionEnded {
                reason: "the session has no way to renew",
            });
        }
    };
    let tokens = match result {
        Ok(tokens) => tokens,
        Err(ApiError::LoginRequired | ApiError::Unauthorized | ApiError::WrongCredentials) => {
            return Err(SyncFetchOutcome::SessionEnded {
                reason: "the server refused to renew the session",
            });
        }
        Err(other) => return Err(SyncFetchOutcome::Failed(Box::new(other.into()))),
    };
    session.expires_at = now.saturating_add(tokens.expires_in);
    session.access_token = tokens.access_token;
    if let Some(refresh) = tokens.refresh_token {
        session.refresh_token = Some(refresh);
    }
    Ok(())
}

/// How a login got its session, and what it already derived.
enum Login {
    /// The password grant: the master key, KDF and salt from prelogin, and the warnings
    /// about them.
    Password { master_key: MasterKey, kdf: Kdf, salt: String, warnings: Vec<AccountWarning> },
    /// The API key grant, which sends no hash; the KDF comes from the sync.
    ApiKey { kdf_change: KdfChange },
}

/// Salts compare as the KDF uses them: trimmed and lowercased.
fn same_salt(first: &str, second: &str) -> bool {
    first.trim().to_lowercase() == second.trim().to_lowercase()
}

/// Emails compare without case or surrounding blanks.
fn same_email(first: &str, second: &str) -> bool {
    same_salt(first, second)
}

/// Checks `offered` and `salt` against the `known` KDF and salt of the same account.
/// Returns whether they changed in a way that was accepted: an upgrade with the same salt,
/// or anything when `kdf_change` accepts it.
///
/// # Errors
/// Unless accepted: [`AccountError::KdfAlgorithmChanged`] for another algorithm, and
/// [`AccountError::KdfDowngrade`] for weaker settings or another salt. Both say they come
/// from a login; `sync()` marks its own.
fn check_kdf_change(
    known: Option<(Kdf, String)>,
    offered: Kdf,
    salt: &str,
    kdf_change: KdfChange,
) -> Result<bool, AccountError> {
    let Some((known, known_salt)) = known else { return Ok(false) };
    let salt_changed = !same_salt(&known_salt, salt);
    match (offered.compare_with(&known), salt_changed, kdf_change) {
        (KdfComparison::Same, false, _) => Ok(false),
        (KdfComparison::Stronger, false, _) | (_, _, KdfChange::AcceptAny) => Ok(true),
        (KdfComparison::DifferentAlgorithm, _, KdfChange::RefuseWeaker) => {
            Err(AccountError::KdfAlgorithmChanged { known, offered, in_sync: false })
        }
        _ => Err(AccountError::KdfDowngrade { known, offered, salt_changed, in_sync: false }),
    }
}

fn kdf_warnings(kdf: Kdf, changed: bool) -> Vec<AccountWarning> {
    let mut warnings = Vec::new();
    if let Kdf::Pbkdf2 { iterations } = kdf
        && kdf.is_below_recommended()
    {
        warnings.push(AccountWarning::KdfBelowRecommended { iterations });
    }
    if changed {
        warnings.push(AccountWarning::KdfChanged);
    }
    warnings
}

fn index_from_sync(
    server: &ServerUrl,
    sync: &SyncResponse,
    kdf: KdfRecord,
    salt: String,
    wrapped_user_key: String,
    now: u64,
) -> CacheIndex {
    CacheIndex {
        format: FORMAT,
        server: server.as_str().to_owned(),
        email: sync.profile.email.clone(),
        user_id: sync.profile.id.clone(),
        kdf,
        salt,
        wrapped_user_key,
        account_keys: sync.profile.account_key_record(),
        security_stamp: sync.profile.security_stamp.clone(),
        last_sync: now,
        sync_file: String::new(),
        sync_sha256: String::new(),
        ssh_keys: Vec::new(),
    }
}

/// The SSH key items of `vault` as the index keeps them. Deleted items are left out.
fn ssh_index(vault: &Vault) -> Vec<CachedSshKey> {
    vault
        .items()
        .filter(|item| !item.deleted)
        .filter_map(|item| {
            let ssh = item.ssh_key.as_ref()?;
            Some(CachedSshKey {
                id: item.id.clone(),
                name: item.name.clone(),
                public_key: ssh.public_key.clone(),
                fingerprint: ssh.fingerprint.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
