// SPDX-License-Identifier: GPL-3.0-or-later

//! What an [`Account`] does for quick unlock: turning it on, unlocking with it, reading
//! its status and turning it off.
//!
//! Both halves that wait for the user are split like a sync is, so a caller that keeps
//! the account behind a lock does not hold it while a system prompt is open or the master
//! key is derived: a *start* under the account, a ticket that runs without it, and a
//! *finish* under the account that refuses the result when the account changed since the
//! start (a lock, a logout, another unlock, a session that ended). The one-call forms
//! ([`Account::quick_unlock`], [`Account::enable_quick_unlock`]) do the three in a row.

use chaveiro_core::secret::SecretBytes;
use rand_core::CryptoRng;

use super::{
    CHALLENGE_LEN, ENTRY, Envelope, PROOF_REFRESH_SECONDS, ParsedEnvelope, ProviderContext,
    ProviderError, QuickUnlockError, QuickUnlockKeyProvider, QuickUnlockLimits, QuickUnlockStatus,
    account_binding, check_secret, credential_id, delete_entries, proof,
};
use crate::account::cache::CacheIndex;
use crate::account::{
    Account, AccountError, Clock, QuickUnlockForget, Report, State, TokenStore, TokenStoreError,
    next_generation,
};
use crate::api::HttpTransport;
use crate::crypto::kdf::MasterKey;
use crate::crypto::keys::SymmetricKey;
use crate::crypto::unlock::decrypt_user_key;

/// A quick unlock started: what the account read, for [`QuickUnlockTicket::derive`]. It
/// holds no secret, and is valid only for the account state it was started in.
pub struct QuickUnlockTicket {
    generation: u64,
    binding: [u8; 32],
    limits: QuickUnlockLimits,
    envelope: ParsedEnvelope,
    proof: proof::ParsedProof,
}

impl std::fmt::Debug for QuickUnlockTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickUnlockTicket").finish_non_exhaustive()
    }
}

/// What the provider and the envelope said, for [`Account::finish_quick_unlock`]. Holds
/// the user key when the envelope opened, and is wiped when dropped.
pub struct QuickUnlockAttempt {
    generation: u64,
    binding: [u8; 32],
    limits: QuickUnlockLimits,
    envelope: ParsedEnvelope,
    outcome: Outcome,
}

impl std::fmt::Debug for QuickUnlockAttempt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickUnlockAttempt").finish_non_exhaustive()
    }
}

enum Outcome {
    /// The envelope opened and its password record verified.
    Opened { user_key: SymmetricKey, secret: SecretBytes, proved_at: u64 },
    /// The provider did not answer with a secret.
    Provider(ProviderError),
    /// The provider answered, and the envelope or the record cannot be used: the reason.
    Unusable(String),
}

impl QuickUnlockTicket {
    /// The challenge the provider is asked to turn into its secret. Not a secret: the
    /// envelope stores it in the clear. A caller whose provider runs in another process
    /// sends it there, and hands the answer back through a provider that relays it.
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.envelope.challenge
    }

    /// Asks `provider` for the key, opens the envelope with it and checks the password
    /// record. Runs without the account and can take as long as the user takes.
    #[must_use]
    pub fn derive(
        self,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> QuickUnlockAttempt {
        let Self { generation, binding, limits, envelope, proof } = self;
        let outcome = match provider
            .derive(&envelope.challenge, context)
            .and_then(|secret| check_secret(&secret).map(|()| secret))
        {
            Err(error) => Outcome::Provider(error),
            Ok(secret) => match envelope.open(&secret, &binding) {
                Err(_) => Outcome::Unusable(
                    "the envelope did not open: the master password, the KDF or the account key \
                     changed since it was made, or its system credential was replaced"
                        .to_owned(),
                ),
                // The user key is what the record's MAC is keyed with, so this is where
                // it can first be checked.
                Ok(user_key) if !proof.verify(&user_key, &binding) => Outcome::Unusable(
                    "the record of the last master password unlock did not verify: it was \
                     edited, or written for another account"
                        .to_owned(),
                ),
                Ok(user_key) => Outcome::Opened { user_key, secret, proved_at: proof.proved_at },
            },
        };
        QuickUnlockAttempt { generation, binding, limits, envelope, outcome }
    }
}

/// Turning quick unlock on, started: for [`EnableQuickUnlockTicket::enrol`].
pub struct EnableQuickUnlockTicket {
    generation: u64,
    index: CacheIndex,
    challenge: [u8; CHALLENGE_LEN],
}

impl std::fmt::Debug for EnableQuickUnlockTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnableQuickUnlockTicket").finish_non_exhaustive()
    }
}

/// A new system credential and the user key it will seal, for
/// [`Account::finish_enable_quick_unlock`]. Wiped when dropped.
pub struct EnabledQuickUnlock {
    generation: u64,
    binding: [u8; 32],
    user_key: SymmetricKey,
    secret: SecretBytes,
    challenge: [u8; CHALLENGE_LEN],
}

impl std::fmt::Debug for EnabledQuickUnlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnabledQuickUnlock").finish_non_exhaustive()
    }
}

impl EnableQuickUnlockTicket {
    /// The challenge the new credential is asked to sign, as for
    /// [`QuickUnlockTicket::challenge`].
    #[must_use]
    pub const fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.challenge
    }

    /// Proves `password`, then asks `provider` for a new credential. Runs without the
    /// account: the key derivation and the system prompt are what take the time.
    ///
    /// The ticket stays usable after a failure, so a caller can try again with another
    /// password without starting over: the password is the user's only proof here, and
    /// the key derivation runs once per try.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`](crate::crypto::CryptoError::WrongPassword) for a
    /// wrong password, with the provider not asked; [`QuickUnlockError::Cancelled`],
    /// [`QuickUnlockError::ProviderUnavailable`] or [`QuickUnlockError::ProviderFailed`]
    /// from the provider.
    pub fn enrol(
        &self,
        password: &str,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<EnabledQuickUnlock, AccountError> {
        let kdf = self.index.kdf.to_kdf()?;
        let master_key = MasterKey::derive(password, &self.index.salt, &kdf)?;
        let user_key = decrypt_user_key(&master_key, &self.index.wrapped_user_key)?;
        let secret = provider
            .enrol(&self.challenge, context)
            .and_then(|secret| check_secret(&secret).map(|()| secret))
            .map_err(|error| provider_failure(&error))?;
        Ok(EnabledQuickUnlock {
            generation: self.generation,
            binding: account_binding(&self.index),
            user_key,
            secret,
            challenge: self.challenge,
        })
    }
}

impl<T, S, C, R> Account<T, S, C, R>
where
    T: HttpTransport,
    S: TokenStore,
    C: Clock,
    R: CryptoRng,
{
    /// A name for the system credential of this account's quick unlock: 16 hex digits
    /// of a digest of the server and the user id, the same on every device and every run.
    /// `None` when logged out.
    #[must_use]
    pub fn quick_unlock_credential_id(&self) -> Option<String> {
        match &self.state {
            State::LoggedOut { .. } => None,
            State::Locked { index, .. } | State::Unlocked { index, .. } => {
                Some(credential_id(index))
            }
        }
    }

    /// Has `forget` called with [`Account::quick_unlock_credential_id`] whenever the account
    /// deletes its envelope by itself (a logout, a session the server ended, a cache that
    /// is gone, an envelope that cannot open), so the system credential goes with it.
    pub fn on_quick_unlock_dropped(&mut self, forget: QuickUnlockForget) {
        self.quick_unlock_forget = Some(forget);
    }

    /// Starts turning quick unlock on: checks the state and takes the account's index and
    /// a new challenge. Run [`EnableQuickUnlockTicket::enrol`] on the ticket without the
    /// account, then [`Account::finish_enable_quick_unlock`].
    ///
    /// # Errors
    /// [`AccountError::WrongState`] when logged out.
    pub fn start_enable_quick_unlock(&mut self) -> Result<EnableQuickUnlockTicket, AccountError> {
        let index = match &self.state {
            State::LoggedOut { .. } => {
                return Err(self.wrong_state("enable quick unlock", "locked or unlocked"));
            }
            State::Locked { index, .. } | State::Unlocked { index, .. } => index.clone(),
        };
        let mut challenge = [0u8; CHALLENGE_LEN];
        self.rng.fill_bytes(&mut challenge);
        Ok(EnableQuickUnlockTicket { generation: self.generation, index, challenge })
    }

    /// Stores the envelope and the password record of an enrolment, dated now. Works on a
    /// locked or an unlocked account; replaces any earlier envelope.
    ///
    /// # Errors
    /// [`QuickUnlockError::Superseded`] when the account changed since the start, with
    /// nothing stored; token store failures.
    pub fn finish_enable_quick_unlock(
        &mut self,
        enabled: EnabledQuickUnlock,
    ) -> Result<(), AccountError> {
        let EnabledQuickUnlock { generation, binding, user_key, secret, challenge } = enabled;
        self.require_generation(generation)?;
        let now = self.clock.now_unix();
        let envelope =
            Envelope::seal(&user_key, &secret, &challenge, &binding, now, 0, &mut self.rng)?;
        // The record first: an envelope without one would only ever be refused.
        self.store_proof(&user_key, &binding, now)?;
        self.store_envelope(&envelope)
    }

    /// Turns quick unlock on, or replaces the envelope: proves `password`, asks `provider`
    /// for a new credential, and stores the user key sealed under it, dated now. This is
    /// [`Account::start_enable_quick_unlock`], [`EnableQuickUnlockTicket::enrol`] and
    /// [`Account::finish_enable_quick_unlock`] in a row, holding the account throughout.
    ///
    /// The password proves the account at this moment, so enabling again with a typed
    /// password starts the age limit over, as a password unlock does.
    ///
    /// # Errors
    /// As those three.
    pub fn enable_quick_unlock(
        &mut self,
        password: &str,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<(), AccountError> {
        let enabled = self.start_enable_quick_unlock()?.enrol(password, provider, context)?;
        self.finish_enable_quick_unlock(enabled)
    }

    /// Starts a quick unlock of a locked account: reads the envelope and the record of the
    /// last master password unlock, and checks them against `limits` as far as they can be
    /// checked without the key. Run [`QuickUnlockTicket::derive`] on the ticket without the
    /// account, then [`Account::finish_quick_unlock`].
    ///
    /// The cache is not read here: a large vault takes a while to load, and this runs
    /// before the dialog opens. [`Account::finish_quick_unlock`] reads it.
    ///
    /// The envelope is deleted when it is unreadable, over its unlock count, or its record
    /// is missing, unreadable, too old or dated ahead of the clock.
    ///
    /// # Errors
    /// [`AccountError::WrongState`] unless locked; [`QuickUnlockError::NotEnrolled`];
    /// [`QuickUnlockError::Invalidated`]; [`QuickUnlockError::Expired`]; token store
    /// failures.
    pub fn start_quick_unlock(
        &mut self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockTicket, AccountError> {
        let binding = match &self.state {
            State::Locked { index, .. } => account_binding(index),
            State::LoggedOut { .. } | State::Unlocked { .. } => {
                return Err(self.wrong_state("quick unlock", "locked"));
            }
        };
        let envelope = self.read_envelope(limits)?;
        let proof = self.read_proof(limits)?;
        Ok(QuickUnlockTicket {
            generation: self.generation,
            binding,
            limits: *limits,
            envelope,
            proof,
        })
    }

    /// Applies a quick unlock that came back, and unlocks as [`Account::unlock`] does.
    ///
    /// The age limit is checked here against the record that verified, so the stored text
    /// cannot extend it. A quick unlock never writes the record: only a password does.
    ///
    /// The envelope is deleted when it cannot open again: it did not open, its record did
    /// not verify or is too old, the user key does not open the account keys, or the system
    /// credential is gone. It is kept when the user cancelled, the provider is unavailable
    /// or failed, or the account changed since the start.
    ///
    /// With [`QuickUnlockLimits::max_unlocks`] set, the count is written back before the
    /// account unlocks, and an unlock whose write fails does not happen. A same-user
    /// attacker who kept an older envelope can restore it and reset the count; the age
    /// limit holds, as the record is authenticated.
    ///
    /// # Errors
    /// [`QuickUnlockError::Superseded`] when the account is not the locked account the
    /// start saw; [`AccountError::QuickUnlock`] otherwise as above; token store failures.
    pub fn finish_quick_unlock(
        &mut self,
        attempt: QuickUnlockAttempt,
    ) -> Result<Report, AccountError> {
        let QuickUnlockAttempt { generation, binding, limits, envelope, outcome } = attempt;
        self.require_generation(generation)?;
        let (user_key, secret, proved_at) = match outcome {
            Outcome::Opened { user_key, secret, proved_at } => (user_key, secret, proved_at),
            Outcome::Provider(error) => return Err(self.provider_error(&error)),
            Outcome::Unusable(reason) => return Err(self.invalidate(&reason)),
        };
        if let Some(reason) = proof::age_refusal(proved_at, &limits, self.clock.now_unix()) {
            return Err(self.refuse_age(&reason, proved_at, &limits));
        }
        // A cache that is gone or unusable logs the account out and takes the envelope.
        let cached = self.load_locked_cache("quick unlock")?;
        if account_binding(&cached.index) != binding {
            return Err(self.invalidate(
                "the cache names another account, KDF or user key than the envelope was made for",
            ));
        }
        if limits.max_unlocks.is_some() {
            let counted = Envelope::seal(
                &user_key,
                &secret,
                &envelope.challenge,
                &binding,
                envelope.created_at,
                envelope.unlocks.saturating_add(1),
                &mut self.rng,
            )?;
            self.store_envelope(&counted)?;
        }
        match self.unlock_with_user_key(user_key, cached) {
            Err(AccountError::Crypto(error)) => {
                // The user key opened the envelope but not the account: it is not this
                // account's key any more.
                Err(self.invalidate(&format!("the account keys did not open ({error})")))
            }
            other => other,
        }
    }

    /// Unlocks with the quick unlock envelope instead of the master password: `provider`
    /// checks the user and makes the key that opens it. This is
    /// [`Account::start_quick_unlock`], [`QuickUnlockTicket::derive`] and
    /// [`Account::finish_quick_unlock`] in a row, holding the account throughout.
    ///
    /// # Errors
    /// As those three.
    pub fn quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
        limits: &QuickUnlockLimits,
        context: &ProviderContext,
    ) -> Result<Report, AccountError> {
        let attempt = self.start_quick_unlock(limits)?.derive(provider, context);
        self.finish_quick_unlock(attempt)
    }

    /// What the account holds for quick unlock, judged by `limits` at the clock's now.
    ///
    /// The date of the last master password unlock is read without the key, so it is a
    /// claim, not proof: the unlock itself checks it. An envelope that this says is
    /// usable can still be refused; one it says is unusable would be.
    ///
    /// # Errors
    /// Token store failures.
    pub fn quick_unlock_status(
        &self,
        limits: &QuickUnlockLimits,
    ) -> Result<QuickUnlockStatus, AccountError> {
        let Some(stored) = self.tokens.get(ENTRY)? else {
            return Ok(QuickUnlockStatus::NotEnrolled);
        };
        let unusable = |reason: String| Ok(QuickUnlockStatus::Unusable { reason });
        let envelope = match Envelope::parse(&stored) {
            Ok(envelope) => envelope,
            Err(reason) => return unusable(reason),
        };
        if let Some(reason) = envelope.count_refusal(limits) {
            return unusable(reason);
        }
        let Some(record) = self.tokens.get(proof::ENTRY)? else {
            return unusable(MISSING_PROOF.to_owned());
        };
        let record = match proof::parse(&record) {
            Ok(record) => record,
            Err(reason) => return unusable(reason),
        };
        if let Some(reason) = proof::age_refusal(record.proved_at, limits, self.clock.now_unix()) {
            return unusable(reason);
        }
        Ok(QuickUnlockStatus::Enrolled {
            created_at: envelope.created_at,
            unlocks: envelope.unlocks,
            password_proved_at: record.proved_at,
        })
    }

    /// Turns quick unlock off: deletes the envelope and its record and asks `provider` to
    /// delete its system credential. The credential is asked even when a delete fails, and
    /// a provider that cannot delete it changes nothing here.
    ///
    /// A quick unlock or an enrolment started before is refused when it finishes
    /// ([`QuickUnlockError::Superseded`]): it would otherwise write the envelope back.
    ///
    /// # Errors
    /// Token store failures.
    pub fn disable_quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), AccountError> {
        self.generation = next_generation();
        let deleted = delete_entries(&self.tokens);
        provider.forget();
        Ok(deleted?)
    }

    /// Writes the record of a master password that just opened the account, when quick
    /// unlock is on. Best effort: a store that fails to write leaves the older record,
    /// which only shortens the window.
    pub(in crate::account) fn record_password_proof(
        &self,
        user_key: &SymmetricKey,
        binding: &[u8; 32],
    ) {
        if matches!(self.tokens.get(ENTRY), Ok(Some(_))) {
            let _ = self.store_proof(user_key, binding, self.clock.now_unix());
        }
    }

    /// Like [`Account::record_password_proof`], for a master password checked against the
    /// account without unlocking it ([`Account::check_password`]), which happens on every
    /// approval that asks for it. The record is written only when the stored one is older
    /// than [`PROOF_REFRESH_SECONDS`], or does not verify: a Credential Manager write costs
    /// about a quarter of a second, and a read nothing. The window this gives away is that
    /// hour at most, and only ever shortens it.
    pub(in crate::account) fn refresh_password_proof(
        &self,
        user_key: &SymmetricKey,
        binding: &[u8; 32],
    ) {
        if !matches!(self.tokens.get(ENTRY), Ok(Some(_))) {
            return;
        }
        let now = self.clock.now_unix();
        let recent = self
            .tokens
            .get(proof::ENTRY)
            .ok()
            .flatten()
            .and_then(|stored| proof::parse(&stored).ok())
            .is_some_and(|record| {
                record.proved_at <= now
                    && now - record.proved_at < PROOF_REFRESH_SECONDS
                    && record.verify(user_key, binding)
            });
        if !recent {
            let _ = self.store_proof(user_key, binding, now);
        }
    }

    fn store_proof(
        &self,
        user_key: &SymmetricKey,
        binding: &[u8; 32],
        proved_at: u64,
    ) -> Result<(), AccountError> {
        let record =
            proof::seal(user_key, binding, proved_at).map_err(|error| AccountError::Cache {
                detail: format!("the master password record could not be written ({error})"),
            })?;
        Ok(self.tokens.set(proof::ENTRY, &record)?)
    }

    /// Reads the envelope and checks its unlock count; one that is unreadable or over the
    /// count is deleted.
    fn read_envelope(
        &mut self,
        limits: &QuickUnlockLimits,
    ) -> Result<ParsedEnvelope, AccountError> {
        let Some(stored) = self.tokens.get(ENTRY)? else {
            return Err(QuickUnlockError::NotEnrolled.into());
        };
        let envelope = match Envelope::parse(&stored) {
            Ok(envelope) => envelope,
            Err(reason) => return Err(self.invalidate(&reason)),
        };
        match envelope.count_refusal(limits) {
            Some(reason) => Err(self.invalidate(&reason)),
            None => Ok(envelope),
        }
    }

    /// Reads the record of the last master password unlock and checks what can be checked
    /// without the key. A record that is missing, unreadable, too old or dated ahead
    /// deletes the envelope: no prompt can make it usable.
    fn read_proof(
        &mut self,
        limits: &QuickUnlockLimits,
    ) -> Result<proof::ParsedProof, AccountError> {
        let Some(stored) = self.tokens.get(proof::ENTRY)? else {
            return Err(self.invalidate(MISSING_PROOF));
        };
        let record = match proof::parse(&stored) {
            Ok(record) => record,
            Err(reason) => return Err(self.invalidate(&reason)),
        };
        match proof::age_refusal(record.proved_at, limits, self.clock.now_unix()) {
            Some(reason) => Err(self.refuse_age(&reason, record.proved_at, limits)),
            None => Ok(record),
        }
    }

    /// Deletes the envelope of a password proved at `proved_at`, which `limits` refuse for
    /// `reason`: [`QuickUnlockError::Expired`] when the age limit ran out, so the user can
    /// be told quick unlock turned off, and [`QuickUnlockError::Invalidated`] for a record
    /// dated ahead of the clock.
    fn refuse_age(
        &mut self,
        reason: &str,
        proved_at: u64,
        limits: &QuickUnlockLimits,
    ) -> AccountError {
        if proof::is_expired(proved_at, limits, self.clock.now_unix()) {
            let _ = self.drop_quick_unlock();
            QuickUnlockError::Expired { max_age_seconds: limits.max_age_seconds }.into()
        } else {
            self.invalidate(reason)
        }
    }

    fn store_envelope(&self, envelope: &Envelope) -> Result<(), AccountError> {
        let json = envelope.to_json().map_err(|error| AccountError::Cache {
            detail: format!("the quick unlock envelope could not be written ({error})"),
        })?;
        Ok(self.tokens.set(ENTRY, &json)?)
    }

    /// Refuses a result whose start saw another account than this one.
    fn require_generation(&self, generation: u64) -> Result<(), AccountError> {
        if self.generation == generation {
            return Ok(());
        }
        Err(QuickUnlockError::Superseded {
            received: format!("the account {}, changed since", self.state.name()),
        }
        .into())
    }

    /// Deletes the envelope and its record and says so. A store that fails to delete them
    /// leaves what the next check refuses again.
    pub(in crate::account) fn invalidate(&mut self, reason: &str) -> AccountError {
        let _ = self.drop_quick_unlock();
        QuickUnlockError::Invalidated { reason: reason.to_owned() }.into()
    }

    /// Deletes the envelope and its record, as every path that gives up on them does (a
    /// logout, a session the server ended, a cache that is gone, an envelope that cannot
    /// open), and has the system credential deleted through
    /// [`Account::on_quick_unlock_dropped`]: nothing can use it any more. The credential is
    /// asked for even without an envelope, since an enrolment that never finished can leave
    /// one behind. Turning quick unlock off asks its own provider instead.
    ///
    /// # Errors
    /// The first failure to delete an entry; the hook is called either way.
    pub(in crate::account) fn drop_quick_unlock(&self) -> Result<(), TokenStoreError> {
        let deleted = delete_entries(&self.tokens);
        if let (Some(forget), Some(credential)) =
            (&self.quick_unlock_forget, self.quick_unlock_credential_id())
        {
            forget(&credential);
        }
        deleted
    }

    /// The account's error for a provider failure; a credential that is gone also deletes
    /// the envelope.
    fn provider_error(&mut self, error: &ProviderError) -> AccountError {
        match error {
            ProviderError::CredentialGone { reason } => {
                self.invalidate(&format!("the system credential is gone ({reason})"))
            }
            other => provider_failure(other),
        }
    }
}

/// Why an envelope without a record is unusable.
const MISSING_PROOF: &str =
    "no record of the last master password unlock, which the age limit counts from";

/// The account's error for a provider failure that keeps the envelope.
fn provider_failure(error: &ProviderError) -> AccountError {
    match error {
        ProviderError::Cancelled => QuickUnlockError::Cancelled,
        ProviderError::Unavailable { reason } => {
            QuickUnlockError::ProviderUnavailable { reason: reason.clone() }
        }
        // A credential that is gone at enrolment is a failure to make one.
        ProviderError::CredentialGone { reason } | ProviderError::Failed { reason } => {
            QuickUnlockError::ProviderFailed { reason: reason.clone() }
        }
    }
    .into()
}
