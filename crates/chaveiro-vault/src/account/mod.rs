// SPDX-License-Identifier: GPL-3.0-or-later

//! One account on one server: login, offline unlock, sync and logout, over an offline
//! cache.
//!
//! An [`Account`] is in one of three states ([`AccountStatus`]):
//!
//! - logged out: no usable cache. A cache that is corrupt, of another format or of
//!   another server also reads as logged out, with the reason;
//! - locked: a cache, no keys in memory. The SSH key list ([`Account::ssh_keys`]) comes
//!   from the cache's cleartext index; [`Account::unlock`] needs only the master password
//!   and no network;
//! - unlocked: the keys and a [`Vault`] in memory.
//!
//! Tokens go to a [`TokenStore`]. The master password and the keys derived from it are
//! never stored; the cache holds only what the server sent, plus the index described in
//! the `cache` module documentation, which keeps the **names of SSH key items in
//! cleartext**.
//!
//! Every call blocks. An account is `Send + Sync` and is meant to be owned by one thread
//! or behind a lock.

use std::fmt;
use std::io::Write;
use std::path::Path;

use chaveiro_core::policy::KeyPolicy;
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
use crate::crypto::kdf::{Kdf, MasterKey};
use crate::crypto::unlock::{decrypt_user_key, unlock_with_user_key};
use crate::model::wire::{KdfRecord, SyncResponse};
use crate::model::{Vault, VaultError, parse_sync, policy_from_fields};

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
    /// The KDF settings or the salt changed on the server since the last sync. The cache
    /// now has the new ones, so the next offline unlock uses them.
    KdfChanged,
}

/// The outcome of a login, unlock or sync.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Warnings, possibly none.
    pub warnings: Vec<AccountWarning>,
}

/// An SSH key item as the cache lists it, available while locked.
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
    /// The policy from the item's `chaveiro.*` fields.
    pub policy: KeyPolicy,
    /// Policy fields that did not parse.
    pub warnings: Vec<String>,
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
    /// The server's answer does not fit this account.
    Inconsistent {
        /// What.
        what: &'static str,
        /// What was expected.
        expected: String,
        /// What arrived.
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
            Self::Inconsistent { what, expected, received } => {
                write!(f, "({what}): expected {expected} | received: {received}")
            }
        }
    }
}

impl std::error::Error for AccountError {}

impl From<ApiError> for AccountError {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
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
pub struct Account<T, S, C, R> {
    client: ApiClient<T>,
    tokens: S,
    clock: C,
    rng: R,
    cache: CacheDir,
    state: State,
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
            client: ApiClient::new(transport, server, device),
            tokens,
            clock,
            rng,
            cache,
            state,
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

    /// The SSH key items of the last sync, from the cache index; available locked or
    /// unlocked, empty when logged out.
    #[must_use]
    pub fn ssh_keys(&self) -> Vec<SshKeyEntry> {
        let index = match &self.state {
            State::LoggedOut { .. } => return Vec::new(),
            State::Locked { index, .. } | State::Unlocked { index, .. } => index,
        };
        index
            .ssh_keys
            .iter()
            .map(|key| {
                let (policy, warnings) = policy_from_fields(&key.policy_fields);
                SshKeyEntry {
                    id: key.id.clone(),
                    name: key.name.clone(),
                    public_key: key.public_key.clone(),
                    fingerprint: key.fingerprint.clone(),
                    policy,
                    warnings,
                }
            })
            .collect()
    }

    /// Asks the server to email a two-factor code, after a login answered
    /// [`ApiError::TwoFactorRequired`] with the email provider.
    ///
    /// # Errors
    /// As the prelogin and email calls.
    pub fn send_two_factor_email(&self, email: &str, password: &str) -> Result<(), AccountError> {
        let prelogin = self.client.prelogin(email)?;
        let salt = prelogin.salt.unwrap_or_else(|| email.to_owned());
        let master_key = MasterKey::derive(password, &salt, &prelogin.kdf)?;
        let hash = master_key.server_password_hash(password);
        Ok(self.client.send_email_login_code(email, &hash)?)
    }

    /// Logs in with email and master password, syncs, unlocks and replaces the cache.
    ///
    /// Without `second_factor`, a remember token from an earlier login is sent when there
    /// is one; if the server no longer accepts it, it is deleted and the error is
    /// [`ApiError::TwoFactorRequired`] as usual.
    ///
    /// # Errors
    /// [`ApiError::WrongCredentials`], [`ApiError::TwoFactorRequired`] and the other
    /// server errors; [`CryptoError::WrongPassword`] if the server accepts the password
    /// but the user key does not decrypt; cache and token store failures.
    pub fn login_with_password(
        &mut self,
        email: &str,
        password: &str,
        second_factor: Option<SecondFactor>,
    ) -> Result<Report, AccountError> {
        let prelogin = self.client.prelogin(email)?;
        let salt = prelogin.salt.clone().unwrap_or_else(|| email.to_owned());
        let master_key = MasterKey::derive(password, &salt, &prelogin.kdf)?;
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
        self.finish_login(&session, Some((master_key, prelogin.kdf, salt)), password)
    }

    /// Logs in with a personal API key, then unlocks with the master password, syncs and
    /// replaces the cache. The key is kept in the token store: API key sessions have no
    /// refresh token, so an expired one logs in again with it.
    ///
    /// # Errors
    /// As [`Account::login_with_password`].
    pub fn login_with_api_key(
        &mut self,
        client_id: &str,
        client_secret: &str,
        password: &str,
    ) -> Result<Report, AccountError> {
        let tokens = self.client.login_with_api_key(client_id, client_secret)?;
        let session = Session::new(tokens, self.clock.now_unix(), Some((client_id, client_secret)));
        self.finish_login(&session, None, password)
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
        let (index, sync) = match self.cache.load() {
            Ok(loaded) => loaded,
            Err(CacheProblem::Empty) => {
                self.state = State::LoggedOut { reason: None };
                return Err(AccountError::Cache { detail: "the cache is gone".into() });
            }
            Err(CacheProblem::Unusable(reason)) => {
                self.state = State::LoggedOut { reason: Some(reason.clone()) };
                return Err(AccountError::Cache { detail: reason });
            }
        };
        let kdf = index.kdf.to_kdf()?;
        let master_key = MasterKey::derive(password, &index.salt, &kdf)?;
        let user_key = decrypt_user_key(&master_key, &index.wrapped_user_key)?;
        let account = unlock_with_user_key(user_key, &index.account_keys.as_wrapped())?;
        let vault = Vault::from_sync_json(&sync, account, &mut self.rng)?;
        self.state = State::Unlocked { index, vault: Box::new(vault), login_required };
        Ok(Report { warnings: kdf_warnings(kdf, false) })
    }

    /// Drops the keys and the vault. Locking a locked or logged-out account does nothing.
    pub fn lock(&mut self) {
        let state = std::mem::replace(&mut self.state, State::LoggedOut { reason: None });
        self.state = match state {
            State::Unlocked { index, login_required, .. } => {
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
    /// ended it; [`AccountError::WrongState`] unless unlocked; server, cache and token
    /// store failures, which leave the cache as it was.
    pub fn sync(&mut self) -> Result<Report, AccountError> {
        if !matches!(self.state, State::Unlocked { .. }) {
            return Err(self.wrong_state("sync", "unlocked"));
        }
        let mut session = match self.tokens.get(SESSION)? {
            Some(bytes) => serde_json::from_slice::<Session>(&bytes).ok(),
            None => None,
        }
        .ok_or_else(|| self.require_login("no stored session"))?;
        if session.expires_at <= self.clock.now_unix().saturating_add(RENEW_MARGIN_SECONDS) {
            self.renew(&mut session)?;
        }
        let bytes = match self.client.sync(&session.access_token) {
            Err(ApiError::Unauthorized) => {
                self.renew(&mut session)?;
                match self.client.sync(&session.access_token) {
                    Err(ApiError::Unauthorized) => {
                        return Err(self.end_session("the server refused a fresh access token"));
                    }
                    result => result?,
                }
            }
            result => result?,
        };
        let sync = parse_sync(&bytes)?;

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
        let (kdf_record, salt, wrapped_user_key) = match sync.master_password_unlock() {
            Some(unlock) => unlock,
            None => (
                old.kdf,
                old.salt.clone(),
                sync.profile.key.clone().unwrap_or(old.wrapped_user_key),
            ),
        };
        let kdf_changed = kdf_record != old.kdf || salt != old.salt;
        let kdf = kdf_record.to_kdf()?;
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
        self.cache.store(&mut new_index, &bytes)?;
        self.state =
            State::Unlocked { index: new_index, vault: Box::new(vault), login_required: false };
        Ok(Report { warnings: kdf_warnings(kdf, kdf_changed) })
    }

    /// Deletes the cache (except the device id) and the stored tokens.
    ///
    /// # Errors
    /// The first cache or token store failure; the rest is still attempted and the
    /// account is logged out either way.
    pub fn logout(&mut self) -> Result<(), AccountError> {
        self.state = State::LoggedOut { reason: None };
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
        prelogin: Option<(MasterKey, Kdf, String)>,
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
                let (kdf, salt) = match &prelogin {
                    Some((_, kdf, salt)) => (*kdf, salt.clone()),
                    None => {
                        let answer = self.client.prelogin(&sync.profile.email)?;
                        (answer.kdf, answer.salt.unwrap_or_else(|| sync.profile.email.clone()))
                    }
                };
                (KdfRecord::from_kdf(kdf), salt, wrapped)
            }
        };
        let kdf = kdf_record.to_kdf()?;
        let master_key = match prelogin {
            Some((master_key, used_kdf, used_salt)) if used_kdf == kdf && used_salt == salt => {
                master_key
            }
            _ => MasterKey::derive(password, &salt, &kdf)?,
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
        self.state = State::Unlocked { index, vault: Box::new(vault), login_required: false };
        Ok(Report { warnings: kdf_warnings(kdf, false) })
    }

    /// Gets a new access token with the refresh token, or the API key.
    fn renew(&mut self, session: &mut Session) -> Result<(), AccountError> {
        let result = match (&session.refresh_token, &session.client_id, &session.client_secret) {
            (Some(refresh), _, _) => self.client.refresh(refresh),
            (None, Some(id), Some(secret)) => self.client.login_with_api_key(id, secret),
            _ => return Err(self.end_session("the session has no way to renew")),
        };
        let tokens = match result {
            Ok(tokens) => tokens,
            Err(ApiError::LoginRequired | ApiError::Unauthorized | ApiError::WrongCredentials) => {
                return Err(self.end_session("the server refused to renew the session"));
            }
            Err(other) => return Err(other.into()),
        };
        session.expires_at = self.clock.now_unix().saturating_add(tokens.expires_in);
        session.access_token = tokens.access_token;
        if let Some(refresh) = tokens.refresh_token {
            session.refresh_token = Some(refresh);
        }
        self.save_session(session)
    }

    fn save_session(&self, session: &Session) -> Result<(), AccountError> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(4096));
        serde_json::to_writer(&mut *bytes, session)
            .map_err(|error| AccountError::Cache { detail: error.to_string() })?;
        bytes.flush()?;
        Ok(self.tokens.set(SESSION, &bytes)?)
    }

    /// Deletes the session and marks the account as needing a login.
    fn end_session(&mut self, reason: &str) -> AccountError {
        // The session is unusable anyway; a store that fails to delete it changes nothing.
        let _ = self.tokens.delete(SESSION);
        self.require_login(reason)
    }

    fn require_login(&mut self, reason: &str) -> AccountError {
        if let State::Locked { login_required, .. } | State::Unlocked { login_required, .. } =
            &mut self.state
        {
            *login_required = true;
        }
        AccountError::LoginRequired { reason: reason.to_owned() }
    }

    fn wrong_state(&self, operation: &'static str, expected: &'static str) -> AccountError {
        AccountError::WrongState { operation, expected, received: self.state.name() }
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
                policy_fields: ssh.policy_fields.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
