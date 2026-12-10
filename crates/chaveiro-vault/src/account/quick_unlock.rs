// SPDX-License-Identifier: GPL-3.0-or-later

//! Quick unlock: unlocking the vault with something other than the master password, such
//! as Windows Hello or Touch ID, without making the password optional.
//!
//! The account keeps a sealed copy of the user key (the *envelope*) in its token store
//! under the entry `quick-unlock`. It opens with a key that only a
//! [`QuickUnlockKeyProvider`] can produce, and the provider produces it only after the user
//! proves presence to the operating system (a face, a fingerprint, a PIN). The envelope is:
//!
//! - a format version;
//! - a random 32-byte *challenge*, which the provider turns into its secret: the same
//!   challenge gives the same secret on the same device and user, and no other input does;
//! - `created_at`: when the user last proved the master password, which is when the
//!   envelope was made ([`Account::enable_quick_unlock`] requires the password);
//! - an unlock count, kept only when [`QuickUnlockLimits::max_unlocks`] is set;
//! - the user key, as the text form of an `EncString` (type 2) under the *wrapping key*.
//!
//! The wrapping key is HKDF-SHA256 of the provider's secret, salted with the challenge,
//! over an info string that holds a digest of the account (user id, KDF settings, salt and
//! wrapped user key as the cache has them), `created_at` and the unlock count. So:
//!
//! - a changed master password, KDF, salt or user key changes the digest, the wrapping key
//!   is another one and the envelope no longer opens;
//! - `created_at` and the count are authenticated: editing either makes the envelope fail
//!   to open, so the age limit cannot be extended by editing the stored text;
//! - the provider's secret is never stored, and the envelope alone, without the user's
//!   presence, opens nothing.
//!
//! What this does not stop: whoever can run code as the user on an unlocked session can
//! ask the provider for the secret as the daemon does, and a same-user attacker who saved
//! an older envelope can put it back, which resets the unlock count (not the age: that is
//! authenticated). It replaces the typing of the master password at unlock and nothing
//! else; approvals that ask for the master password keep asking for the typed one.

use std::fmt;
use std::sync::Mutex;

use chaveiro_core::secret::SecretBytes;
use hkdf::Hkdf;
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::cache::CacheIndex;
use super::{Account, AccountError, Clock, Report, State, TokenStore};
use crate::api::HttpTransport;
use crate::crypto::encoding::{b64_decode, b64_encode};
use crate::crypto::kdf::MasterKey;
use crate::crypto::keys::SymmetricKey;
use crate::crypto::unlock::decrypt_user_key;
use crate::crypto::{CryptoError, EncString};

/// Token store entry of the envelope.
pub(super) const ENTRY: &str = "quick-unlock";
/// The envelope format this code writes and reads.
const ENVELOPE_VERSION: u32 = 1;
/// The size of the challenge, in bytes.
pub const CHALLENGE_LEN: usize = 32;
/// The shortest provider secret accepted, in bytes: shorter than the key it protects is
/// a weaker lock than the password's own.
pub const MIN_SECRET_LEN: usize = 32;
// The error text of `wrapping_key` names this size as a literal.
const _: () = assert!(MIN_SECRET_LEN == 32);
/// An envelope dated further ahead than this is not believed: a clock that was set back
/// would otherwise stretch its age limit.
const FUTURE_SKEW_SECONDS: u64 = 300;
/// Domain separation of the wrapping key.
const WRAPPING_INFO: &[u8] = b"chaveiro quick-unlock v1";
/// Domain separation of the account digest.
const BINDING_LABEL: &[u8] = b"chaveiro quick-unlock account v1";

/// How long an envelope may be used after the master password last proved it: 14 days.
pub const DEFAULT_MAX_AGE_SECONDS: u64 = 14 * 24 * 60 * 60;

/// When an envelope stops being accepted. Both bounds are checked on every quick unlock;
/// the envelope is deleted when one is crossed, and the master password is needed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuickUnlockLimits {
    /// Seconds since the master password was last proved ([`DEFAULT_MAX_AGE_SECONDS`]).
    pub max_age_seconds: u64,
    /// How many quick unlocks one proof of the password allows, when limited. Counting
    /// rewrites the envelope at each unlock, which costs a token store write (about a
    /// quarter of a second in Windows Credential Manager), so it is off by default.
    pub max_unlocks: Option<u32>,
}

impl Default for QuickUnlockLimits {
    fn default() -> Self {
        Self { max_age_seconds: DEFAULT_MAX_AGE_SECONDS, max_unlocks: None }
    }
}

/// Extra input of a provider call.
///
/// Windows Hello can parent its dialog to a window of the caller, which keeps it from
/// opening behind other windows; a provider that cannot ignores the field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProviderContext {
    /// The native handle of the window to parent the user-presence dialog to, as an
    /// integer (an `HWND` on Windows).
    pub window: Option<u64>,
}

/// Whether a provider can be used on this device now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    /// The device can prove the user's presence and make the secret.
    Available,
    /// It cannot, and why.
    Unavailable {
        /// What is missing, as the system said it.
        reason: String,
    },
}

/// Why a provider call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderError {
    /// The user dismissed the prompt or did not pass it. Nothing is invalidated: they can
    /// try again.
    Cancelled,
    /// The mechanism cannot be used now (no Hello set up, the device is busy). Nothing is
    /// invalidated.
    Unavailable {
        /// Why.
        reason: String,
    },
    /// The system has no credential for this challenge any more, because it was deleted
    /// or reset (a new PIN or enrolment). The envelope cannot open again and is deleted.
    CredentialGone {
        /// Why.
        reason: String,
    },
    /// Any other failure. Nothing is invalidated.
    Failed {
        /// What went wrong, without secret material.
        reason: String,
    },
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str(
                "(quick unlock): expected the user to pass the system prompt | received: \
                 cancelled",
            ),
            Self::Unavailable { reason } => write!(
                f,
                "(quick unlock): expected the system prompt to be available | received: {reason}"
            ),
            Self::CredentialGone { reason } => write!(
                f,
                "(quick unlock credential): expected the system credential of the envelope | \
                 received: {reason}"
            ),
            Self::Failed { reason } => {
                write!(
                    f,
                    "(quick unlock): expected the system to make the key | received: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for ProviderError {}

/// The operating system side of quick unlock: a key that exists only after the user proves
/// presence.
///
/// The account calls it with a challenge and uses the bytes it returns as input key
/// material for HKDF. A provider has to guarantee:
///
/// - the same challenge always gives the same secret, on this device, for this user, until
///   [`forget`](Self::forget) or a reset of the system credential;
/// - the secret is at least [`MIN_SECRET_LEN`] bytes and unpredictable without the
///   system's check of the user;
/// - nothing is kept by the provider beyond what the system holds.
///
/// A mechanism whose determinism the platform does not promise (Windows Hello's RSA
/// signature) has to prove it in [`enrol`](Self::enrol), by making the secret twice and
/// comparing, and fail otherwise: a secret that cannot be made again locks the user out of
/// quick unlock only, as the master password stays the root secret.
///
/// Calls block, can take seconds (the user is answering a prompt) and may run on any
/// thread.
pub trait QuickUnlockKeyProvider: Send + Sync {
    /// Whether the device can do quick unlock now.
    fn availability(&self) -> Availability;

    /// Makes a new system credential, replacing the one of an earlier enrolment, and
    /// returns the secret it gives for `challenge`.
    ///
    /// # Errors
    /// [`ProviderError`]: the user cancelled, the mechanism is unavailable, or it failed.
    fn enrol(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError>;

    /// The secret the system credential gives for `challenge`, after it checks the user.
    ///
    /// # Errors
    /// [`ProviderError::CredentialGone`] when the credential no longer exists; the other
    /// variants as for [`enrol`](Self::enrol).
    fn derive(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError>;

    /// Deletes the system credential. Called when the user turns quick unlock off; the
    /// envelope is useless without it. A credential that is gone already is not an error,
    /// and a failure here changes nothing for the caller.
    fn forget(&self) {}
}

/// What the account says about its envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickUnlockStatus {
    /// No envelope.
    NotEnrolled,
    /// An envelope the limits still accept. It may fail to open later: only the provider
    /// and the account can tell.
    Enrolled {
        /// When the master password last proved it.
        created_at: u64,
        /// The quick unlocks counted since, when [`QuickUnlockLimits::max_unlocks`] is set.
        unlocks: u32,
    },
    /// An envelope that no unlock will accept, and why. The next quick unlock deletes it.
    Unusable {
        /// Why, in the form of an error's received part.
        reason: String,
    },
}

/// Why a quick unlock did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuickUnlockError {
    /// No envelope: quick unlock was never turned on, or an earlier failure deleted it.
    NotEnrolled,
    /// The user cancelled the system prompt. The envelope is kept.
    Cancelled,
    /// The mechanism cannot be used now. The envelope is kept.
    ProviderUnavailable {
        /// Why.
        reason: String,
    },
    /// The system failed to make the key. The envelope is kept.
    ProviderFailed {
        /// Why.
        reason: String,
    },
    /// The envelope cannot be used and was deleted: expired, edited, for another
    /// password or KDF, or its system credential is gone. The master password unlocks and
    /// quick unlock has to be turned on again.
    Invalidated {
        /// Why.
        reason: String,
    },
}

impl fmt::Display for QuickUnlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEnrolled => f.write_str(
                "(quick unlock): expected quick unlock turned on | received: no envelope; unlock \
                 with the master password",
            ),
            Self::Cancelled => f.write_str(
                "(quick unlock): expected the user to pass the system prompt | received: \
                 cancelled",
            ),
            Self::ProviderUnavailable { reason } => write!(
                f,
                "(quick unlock): expected the system prompt to be available | received: {reason}"
            ),
            Self::ProviderFailed { reason } => write!(
                f,
                "(quick unlock): expected the system to make the key | received: {reason}"
            ),
            Self::Invalidated { reason } => write!(
                f,
                "(quick unlock): expected a usable envelope | received: {reason}; it was \
                 deleted, unlock with the master password"
            ),
        }
    }
}

impl std::error::Error for QuickUnlockError {}

/// The stored form of the envelope. Unknown fields are refused: an envelope of a newer
/// format must not be half understood.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Envelope {
    v: u32,
    /// Base64 of the 32-byte challenge.
    challenge: String,
    created_at: u64,
    unlocks: u32,
    /// Text form of the `EncString` holding the user key.
    wrapped: String,
}

/// An envelope after its fields were read and checked for shape.
pub(super) struct ParsedEnvelope {
    pub(super) challenge: [u8; CHALLENGE_LEN],
    pub(super) created_at: u64,
    pub(super) unlocks: u32,
    pub(super) wrapped: EncString,
}

impl Envelope {
    /// An envelope holding `user_key` under the wrapping key made from `secret`.
    pub(super) fn seal(
        user_key: &SymmetricKey,
        secret: &SecretBytes,
        challenge: &[u8; CHALLENGE_LEN],
        binding: &[u8; 32],
        created_at: u64,
        unlocks: u32,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, CryptoError> {
        let wrapping = wrapping_key(secret, challenge, binding, created_at, unlocks)?;
        let wrapped = user_key.wrap_with(&wrapping, rng)?;
        Ok(Self {
            v: ENVELOPE_VERSION,
            challenge: b64_encode(challenge),
            created_at,
            unlocks,
            wrapped: wrapped.to_string(),
        })
    }

    pub(super) fn to_json(&self) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
        serde_json::to_vec(self).map(Zeroizing::new)
    }

    /// Reads stored bytes. The error is the received part of a message.
    pub(super) fn parse(bytes: &[u8]) -> Result<ParsedEnvelope, String> {
        let envelope: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("an unreadable envelope ({error})"))?;
        if envelope.v != ENVELOPE_VERSION {
            return Err(format!(
                "envelope version {}, this build reads {ENVELOPE_VERSION}",
                envelope.v
            ));
        }
        let challenge = b64_decode("quick unlock challenge", &envelope.challenge)
            .map_err(|error| error.to_string())?;
        let challenge: [u8; CHALLENGE_LEN] = challenge.try_into().map_err(|rest: Vec<u8>| {
            format!("a challenge of {} bytes, expected {CHALLENGE_LEN}", rest.len())
        })?;
        let wrapped = envelope
            .wrapped
            .parse::<EncString>()
            .map_err(|error| format!("an unreadable sealed key ({error})"))?;
        Ok(ParsedEnvelope {
            challenge,
            created_at: envelope.created_at,
            unlocks: envelope.unlocks,
            wrapped,
        })
    }
}

impl ParsedEnvelope {
    /// Why the limits do not accept this envelope at `now`, if they do not.
    pub(super) fn refusal(&self, limits: &QuickUnlockLimits, now: u64) -> Option<String> {
        if self.created_at > now.saturating_add(FUTURE_SKEW_SECONDS) {
            return Some(format!(
                "an envelope dated {} seconds ahead of the clock",
                self.created_at - now
            ));
        }
        let age = now.saturating_sub(self.created_at);
        if age > limits.max_age_seconds {
            return Some(format!(
                "an envelope {age} seconds past the master password, the limit is {}",
                limits.max_age_seconds
            ));
        }
        if let Some(max) = limits.max_unlocks
            && self.unlocks >= max
        {
            return Some(format!("{} quick unlocks used, the limit is {max}", self.unlocks));
        }
        None
    }

    /// Opens the envelope: the user key it holds.
    pub(super) fn open(
        &self,
        secret: &SecretBytes,
        binding: &[u8; 32],
    ) -> Result<SymmetricKey, CryptoError> {
        let wrapping =
            wrapping_key(secret, &self.challenge, binding, self.created_at, self.unlocks)?;
        SymmetricKey::unwrap_with(&wrapping, &self.wrapped)
    }
}

/// SHA-256 over the parts of the cache that make the user key what it is: the user id, the
/// KDF settings, the salt and the wrapped user key. Each field is length-prefixed, so no
/// two accounts hash the same bytes.
pub(super) fn account_binding(index: &CacheIndex) -> [u8; 32] {
    fn field(hash: &mut Sha256, bytes: &[u8]) {
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    fn optional(hash: &mut Sha256, value: Option<u32>) {
        match value {
            Some(value) => {
                hash.update([1]);
                hash.update(value.to_be_bytes());
            }
            None => hash.update([0]),
        }
    }
    let mut hash = Sha256::new();
    field(&mut hash, BINDING_LABEL);
    field(&mut hash, index.user_id.as_bytes());
    hash.update(index.kdf.kdf_type.to_be_bytes());
    hash.update(index.kdf.iterations.to_be_bytes());
    optional(&mut hash, index.kdf.memory);
    optional(&mut hash, index.kdf.parallelism);
    field(&mut hash, index.salt.as_bytes());
    field(&mut hash, index.wrapped_user_key.as_bytes());
    hash.finalize().into()
}

/// The 64-byte key that seals the user key: HKDF-SHA256 of `secret`, salted with the
/// challenge, with the account digest, `created_at` and the count in the info.
pub(super) fn wrapping_key(
    secret: &SecretBytes,
    challenge: &[u8; CHALLENGE_LEN],
    binding: &[u8; 32],
    created_at: u64,
    unlocks: u32,
) -> Result<SymmetricKey, CryptoError> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(CryptoError::malformed(
            "quick unlock secret",
            "at least 32 bytes",
            format!("{} bytes", secret.len()),
        ));
    }
    let mut info = Vec::with_capacity(WRAPPING_INFO.len() + 32 + 8 + 4);
    info.extend_from_slice(WRAPPING_INFO);
    info.extend_from_slice(binding);
    info.extend_from_slice(&created_at.to_be_bytes());
    info.extend_from_slice(&unlocks.to_be_bytes());
    let hkdf = Hkdf::<Sha256>::new(Some(challenge), secret.expose());
    let mut key = Zeroizing::new([0u8; 64]);
    hkdf.expand(&info, key.as_mut_slice()).map_err(|_| {
        CryptoError::malformed("quick unlock key", "a 64-byte HKDF output", "a refused length")
    })?;
    SymmetricKey::from_bytes(key.as_slice())
}

impl<T, S, C, R> Account<T, S, C, R>
where
    T: HttpTransport,
    S: TokenStore,
    C: Clock,
    R: CryptoRng,
{
    /// Turns quick unlock on, or replaces the envelope: proves `password`, asks `provider`
    /// for a new credential, and stores the user key sealed under it, dated now.
    ///
    /// Works on a locked or an unlocked account. The password is the proof that makes the
    /// envelope's date the day the user last typed it; a caller that unlocks with the
    /// password after an envelope ran out should enrol again here, with the same password,
    /// to start the age over.
    ///
    /// The provider's prompt may appear (a new credential asks the user once), so this
    /// can take seconds.
    ///
    /// # Errors
    /// [`CryptoError::WrongPassword`] for a wrong password; [`AccountError::WrongState`]
    /// when logged out; [`QuickUnlockError::Cancelled`], [`QuickUnlockError::ProviderUnavailable`]
    /// or [`QuickUnlockError::ProviderFailed`] from the provider, with any earlier envelope
    /// left as it was; token store failures.
    pub fn enable_quick_unlock(
        &mut self,
        password: &str,
        provider: &dyn QuickUnlockKeyProvider,
        context: &ProviderContext,
    ) -> Result<(), AccountError> {
        let index = match &self.state {
            State::LoggedOut { .. } => {
                return Err(self.wrong_state("enable quick unlock", "locked or unlocked"));
            }
            State::Locked { index, .. } | State::Unlocked { index, .. } => index,
        };
        let binding = account_binding(index);
        let kdf = index.kdf.to_kdf()?;
        let master_key = MasterKey::derive(password, &index.salt, &kdf)?;
        let user_key = decrypt_user_key(&master_key, &index.wrapped_user_key)?;

        let mut challenge = [0u8; CHALLENGE_LEN];
        self.rng.fill_bytes(&mut challenge);
        let secret = provider
            .enrol(&challenge, context)
            .and_then(|secret| check_secret(&secret).map(|()| secret))
            .map_err(|error| provider_failure(&error))?;
        let envelope = Envelope::seal(
            &user_key,
            &secret,
            &challenge,
            &binding,
            self.clock.now_unix(),
            0,
            &mut self.rng,
        )?;
        self.store_envelope(&envelope)
    }

    /// Unlocks with the quick unlock envelope instead of the master password: `provider`
    /// checks the user and makes the key that opens it.
    ///
    /// Checks in this order: the envelope exists and is readable, `limits` accept it, the
    /// provider answers, the envelope opens under the key and the account as the cache has
    /// it now, and the account keys and the vault open under the user key inside. The
    /// result is the same as [`Account::unlock`]'s.
    ///
    /// The envelope is deleted when it cannot open again: unreadable, over a limit, dated
    /// ahead of the clock, sealed for another password or KDF or another key, or the
    /// system credential is gone. It is kept when the user cancels, the provider is
    /// unavailable or fails, or the cache or the token store fails.
    ///
    /// With [`QuickUnlockLimits::max_unlocks`] set, the count is written back before the
    /// account unlocks, and an unlock whose write fails does not happen. A same-user
    /// attacker who kept an older envelope can restore it and reset the count; the age
    /// limit holds, as the date is authenticated.
    ///
    /// # Errors
    /// [`AccountError::WrongState`] unless locked; [`AccountError::QuickUnlock`] as above;
    /// [`AccountError::Cache`] when the cache became unusable, which also logs the account
    /// out.
    pub fn quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
        limits: &QuickUnlockLimits,
        context: &ProviderContext,
    ) -> Result<Report, AccountError> {
        if !matches!(self.state, State::Locked { .. }) {
            return Err(self.wrong_state("quick unlock", "locked"));
        }
        let envelope = self.read_envelope(limits)?;
        let cached = self.load_locked_cache("quick unlock")?;
        let binding = account_binding(&cached.index);
        let secret = provider
            .derive(&envelope.challenge, context)
            .and_then(|secret| check_secret(&secret).map(|()| secret))
            .map_err(|error| self.provider_error(&error))?;
        let user_key = envelope.open(&secret, &binding).map_err(|_| {
            self.invalidate(
                "the envelope did not open: the master password, the KDF or the account key \
                 changed since it was made, or its system credential was replaced",
            )
        })?;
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

    /// What the account holds for quick unlock, judged by `limits` at the clock's now.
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
        Ok(match Envelope::parse(&stored) {
            Err(reason) => QuickUnlockStatus::Unusable { reason },
            Ok(envelope) => match envelope.refusal(limits, self.clock.now_unix()) {
                Some(reason) => QuickUnlockStatus::Unusable { reason },
                None => QuickUnlockStatus::Enrolled {
                    created_at: envelope.created_at,
                    unlocks: envelope.unlocks,
                },
            },
        })
    }

    /// Turns quick unlock off: deletes the envelope and asks `provider` to delete its
    /// system credential. The credential is asked even when the envelope delete fails, and
    /// a provider that cannot delete it changes nothing here.
    ///
    /// # Errors
    /// Token store failures.
    pub fn disable_quick_unlock(
        &mut self,
        provider: &dyn QuickUnlockKeyProvider,
    ) -> Result<(), AccountError> {
        let deleted = self.tokens.delete(ENTRY);
        provider.forget();
        Ok(deleted?)
    }

    /// Reads the envelope and checks it against `limits`; one that is unreadable or over a
    /// limit is deleted.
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
        match envelope.refusal(limits, self.clock.now_unix()) {
            Some(reason) => Err(self.invalidate(&reason)),
            None => Ok(envelope),
        }
    }

    fn store_envelope(&self, envelope: &Envelope) -> Result<(), AccountError> {
        let json = envelope.to_json().map_err(|error| AccountError::Cache {
            detail: format!("the quick unlock envelope could not be written ({error})"),
        })?;
        Ok(self.tokens.set(ENTRY, &json)?)
    }

    /// Deletes the envelope and says so. A store that fails to delete it leaves an
    /// envelope the next check refuses again.
    fn invalidate(&mut self, reason: &str) -> AccountError {
        let _ = self.tokens.delete(ENTRY);
        QuickUnlockError::Invalidated { reason: reason.to_owned() }.into()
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

/// Why a provider's secret is not usable, if it is not.
pub(super) fn check_secret(secret: &SecretBytes) -> Result<(), ProviderError> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(ProviderError::Failed {
            reason: format!(
                "a secret of {} bytes, expected at least {MIN_SECRET_LEN}",
                secret.len()
            ),
        });
    }
    Ok(())
}

/// A [`QuickUnlockKeyProvider`] that makes its secrets from a seed instead of asking the
/// system. For tests of the account and of what builds on it.
///
/// Enrolling makes a new credential (a new seed), so the secret of an earlier envelope
/// stops matching, as with a real credential that was replaced.
#[derive(Debug, Default)]
pub struct FakeQuickUnlockProvider {
    state: Mutex<FakeState>,
}

#[derive(Debug, Default)]
struct FakeState {
    /// Seed of the credential, when there is one.
    credential: Option<[u8; 32]>,
    enrols: u32,
    derives: u32,
    forgets: u32,
    /// The window of the latest call.
    window: Option<u64>,
    /// Makes every call fail with this, while set.
    unavailable: Option<String>,
    /// Makes the next `derive` fail with this.
    next_derive_error: Option<ProviderError>,
    /// The size of the secrets, 64 bytes unless a test says otherwise.
    secret_len: Option<usize>,
}

impl FakeQuickUnlockProvider {
    /// A provider with no credential.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Makes every call fail as unavailable with `reason`, until [`Self::set_available`].
    pub fn set_unavailable(&self, reason: &str) {
        self.state().unavailable = Some(reason.to_owned());
    }

    /// Undoes [`Self::set_unavailable`].
    pub fn set_available(&self) {
        self.state().unavailable = None;
    }

    /// Makes the next `derive` fail with `error`; later ones work again.
    pub fn fail_next_derive(&self, error: ProviderError) {
        self.state().next_derive_error = Some(error);
    }

    /// Deletes the credential as the system does when the user resets Hello: `derive`
    /// then reports [`ProviderError::CredentialGone`].
    pub fn lose_credential(&self) {
        self.state().credential = None;
    }

    /// Makes later secrets `length` bytes long, to test the minimum.
    pub fn set_secret_len(&self, length: usize) {
        self.state().secret_len = Some(length);
    }

    /// How many times `enrol` succeeded.
    #[must_use]
    pub fn enrols(&self) -> u32 {
        self.state().enrols
    }

    /// How many times `derive` was called, whatever it answered.
    #[must_use]
    pub fn derives(&self) -> u32 {
        self.state().derives
    }

    /// How many times `forget` was called.
    #[must_use]
    pub fn forgets(&self) -> u32 {
        self.state().forgets
    }

    /// The window the latest `enrol` or `derive` was given.
    #[must_use]
    pub fn last_window(&self) -> Option<u64> {
        self.state().window
    }

    fn secret_for(state: &FakeState, seed: &[u8; 32], challenge: &[u8]) -> SecretBytes {
        let length = state.secret_len.unwrap_or(64);
        let mut bytes = Vec::with_capacity(length);
        let mut block = 0u32;
        while bytes.len() < length {
            let mut hash = Sha256::new();
            hash.update(b"fake quick unlock provider");
            hash.update(seed);
            hash.update(challenge);
            hash.update(block.to_be_bytes());
            bytes.extend_from_slice(&hash.finalize());
            block += 1;
        }
        bytes.truncate(length);
        SecretBytes::new(bytes)
    }
}

impl QuickUnlockKeyProvider for FakeQuickUnlockProvider {
    fn availability(&self) -> Availability {
        match &self.state().unavailable {
            Some(reason) => Availability::Unavailable { reason: reason.clone() },
            None => Availability::Available,
        }
    }

    fn enrol(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let mut state = self.state();
        state.window = context.window;
        if let Some(reason) = &state.unavailable {
            return Err(ProviderError::Unavailable { reason: reason.clone() });
        }
        state.enrols += 1;
        let mut hash = Sha256::new();
        hash.update(b"fake credential");
        hash.update(state.enrols.to_be_bytes());
        let seed: [u8; 32] = hash.finalize().into();
        state.credential = Some(seed);
        Ok(Self::secret_for(&state, &seed, challenge))
    }

    fn derive(
        &self,
        challenge: &[u8; CHALLENGE_LEN],
        context: &ProviderContext,
    ) -> Result<SecretBytes, ProviderError> {
        let mut state = self.state();
        state.window = context.window;
        state.derives += 1;
        if let Some(error) = state.next_derive_error.take() {
            return Err(error);
        }
        if let Some(reason) = &state.unavailable {
            return Err(ProviderError::Unavailable { reason: reason.clone() });
        }
        let Some(seed) = state.credential else {
            return Err(ProviderError::CredentialGone {
                reason: "the fake credential was deleted".into(),
            });
        };
        Ok(Self::secret_for(&state, &seed, challenge))
    }

    fn forget(&self) {
        let mut state = self.state();
        state.forgets += 1;
        state.credential = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::cache::CachedSshKey;
    use crate::model::wire::KdfRecord;

    fn index() -> CacheIndex {
        CacheIndex {
            format: 1,
            server: "https://vault.example".into(),
            email: "me@example.org".into(),
            user_id: "user-1".into(),
            kdf: KdfRecord { kdf_type: 0, iterations: 600_000, memory: None, parallelism: None },
            salt: "me@example.org".into(),
            wrapped_user_key: "2.aXY=|Y3Q=|bWFj".into(),
            account_keys: Default::default(),
            security_stamp: None,
            last_sync: 0,
            sync_file: "sync-0000000000000000.json".into(),
            sync_sha256: String::new(),
            ssh_keys: Vec::<CachedSshKey>::new(),
        }
    }

    fn secret(byte: u8, length: usize) -> SecretBytes {
        SecretBytes::new(vec![byte; length])
    }

    const CHALLENGE: [u8; CHALLENGE_LEN] = [7; CHALLENGE_LEN];

    fn key_bytes(key: &SymmetricKey) -> Vec<u8> {
        key.material().to_vec()
    }

    #[test]
    fn binding_changes_with_every_account_field() {
        let base = account_binding(&index());
        assert_eq!(base, account_binding(&index()), "the digest is deterministic");
        let mut changed = Vec::new();
        let mut edit = |change: &dyn Fn(&mut CacheIndex)| {
            let mut other = index();
            change(&mut other);
            changed.push(account_binding(&other));
        };
        edit(&|other| other.user_id = "user-2".into());
        edit(&|other| other.kdf.kdf_type = 1);
        edit(&|other| other.kdf.iterations += 1);
        edit(&|other| other.kdf.memory = Some(64));
        edit(&|other| other.kdf.parallelism = Some(4));
        edit(&|other| other.salt = "other@example.org".into());
        edit(&|other| other.wrapped_user_key = "2.aXY=|Y3Q=|bWFk".into());
        for (position, digest) in changed.iter().enumerate() {
            assert_ne!(*digest, base, "(binding field {position}): expected a changed digest");
        }
        // Moving a byte between two adjacent fields must not give the same digest.
        let mut moved = index();
        moved.user_id = "user-1me".into();
        moved.salt = "@example.org".into();
        assert_ne!(account_binding(&moved), base, "(binding): expected length-prefixed fields");
    }

    #[test]
    fn wrapping_key_depends_on_every_input() {
        let binding = [1u8; 32];
        let base = key_bytes(&wrapping_key(&secret(9, 64), &CHALLENGE, &binding, 100, 0).unwrap());
        assert_eq!(base.len(), 64);
        let same = wrapping_key(&secret(9, 64), &CHALLENGE, &binding, 100, 0).unwrap();
        assert_eq!(key_bytes(&same), base, "the same inputs make the same key");
        let others = [
            wrapping_key(&secret(8, 64), &CHALLENGE, &binding, 100, 0),
            wrapping_key(&secret(9, 64), &[8; CHALLENGE_LEN], &binding, 100, 0),
            wrapping_key(&secret(9, 64), &CHALLENGE, &[2; 32], 100, 0),
            wrapping_key(&secret(9, 64), &CHALLENGE, &binding, 101, 0),
            wrapping_key(&secret(9, 64), &CHALLENGE, &binding, 100, 1),
        ];
        for (position, other) in others.into_iter().enumerate() {
            assert_ne!(
                key_bytes(&other.unwrap()),
                base,
                "(wrapping input {position}): expected another key"
            );
        }
    }

    #[test]
    fn wrapping_key_refuses_a_short_secret() {
        let error = wrapping_key(&secret(9, 31), &CHALLENGE, &[0; 32], 0, 0).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(quick unlock secret): expected at least 32 bytes | received: 31 bytes"
        );
        assert!(wrapping_key(&secret(9, 32), &CHALLENGE, &[0; 32], 0, 0).is_ok());
    }

    #[test]
    fn check_secret_names_the_size() {
        assert_eq!(check_secret(&secret(1, 32)), Ok(()));
        assert_eq!(
            check_secret(&secret(1, 5)).unwrap_err().to_string(),
            "(quick unlock): expected the system to make the key | received: a secret of 5 \
             bytes, expected at least 32"
        );
    }

    fn user_key() -> SymmetricKey {
        let mut rng = crate::crypto::test_rng::HashRng::new(3);
        SymmetricKey::generate_aes256_cbc_hmac(&mut rng)
    }

    fn sealed(created_at: u64, unlocks: u32) -> (SymmetricKey, Envelope) {
        let key = user_key();
        let mut rng = crate::crypto::test_rng::HashRng::new(4);
        let envelope = Envelope::seal(
            &key,
            &secret(5, 64),
            &CHALLENGE,
            &[6; 32],
            created_at,
            unlocks,
            &mut rng,
        )
        .unwrap();
        (key, envelope)
    }

    #[test]
    fn an_envelope_round_trips_and_opens_only_with_its_secret_and_binding() {
        let (key, envelope) = sealed(1_000, 2);
        let stored = envelope.to_json().unwrap();
        let parsed = Envelope::parse(&stored).unwrap();
        assert_eq!((parsed.created_at, parsed.unlocks, parsed.challenge), (1_000, 2, CHALLENGE));
        let opened = parsed.open(&secret(5, 64), &[6; 32]).unwrap();
        assert_eq!(key_bytes(&opened), key_bytes(&key));
        assert!(parsed.open(&secret(4, 64), &[6; 32]).is_err(), "another secret");
        assert!(parsed.open(&secret(5, 64), &[7; 32]).is_err(), "another account");
        let text = String::from_utf8(stored.to_vec()).unwrap();
        assert!(!text.contains(&hex_of(&key_bytes(&key))), "the key is not stored in the clear");
    }

    fn hex_of(bytes: &[u8]) -> String {
        crate::crypto::encoding::hex_encode(bytes)
    }

    #[test]
    fn editing_the_age_or_the_count_in_the_stored_text_breaks_the_envelope() {
        let (_, envelope) = sealed(1_000, 2);
        let stored = String::from_utf8(envelope.to_json().unwrap().to_vec()).unwrap();
        for (from, to) in
            [("\"createdAt\":1000", "\"createdAt\":9000"), ("\"unlocks\":2", "\"unlocks\":0")]
        {
            assert!(stored.contains(from), "(fixture): expected {from} in {stored}");
            let edited = Envelope::parse(stored.replace(from, to).as_bytes()).unwrap();
            assert!(
                edited.open(&secret(5, 64), &[6; 32]).is_err(),
                "(edit {from} -> {to}): expected the envelope to stop opening"
            );
        }
    }

    #[test]
    fn parse_names_what_is_wrong() {
        let parse = |text: &str| Envelope::parse(text.as_bytes()).err().unwrap_or_default();
        assert!(parse("not json").starts_with("an unreadable envelope"));
        let (_, envelope) = sealed(1, 0);
        let stored = String::from_utf8(envelope.to_json().unwrap().to_vec()).unwrap();
        assert_eq!(
            parse(&stored.replace("\"v\":1", "\"v\":2")),
            "envelope version 2, this build reads 1"
        );
        assert!(parse(&stored.replace("}", ",\"extra\":1}")).starts_with("an unreadable envelope"));
        let short = b64_encode(&[1u8; 5]);
        let challenge = b64_encode(&CHALLENGE);
        assert_eq!(
            parse(&stored.replace(&challenge, &short)),
            "a challenge of 5 bytes, expected 32"
        );
        assert!(
            parse(&stored.replace("\"wrapped\":\"2.", "\"wrapped\":\"9."))
                .starts_with("an unreadable sealed key")
        );
    }

    #[test]
    fn refusal_applies_the_age_count_and_clock_limits() {
        let parsed = |created_at, unlocks| {
            let (_, envelope) = sealed(created_at, unlocks);
            Envelope::parse(&envelope.to_json().unwrap()).unwrap()
        };
        let limits = QuickUnlockLimits { max_age_seconds: 100, max_unlocks: Some(3) };
        assert_eq!(parsed(1_000, 0).refusal(&limits, 1_100), None, "the limit itself is allowed");
        assert_eq!(
            parsed(1_000, 0).refusal(&limits, 1_101).as_deref(),
            Some("an envelope 101 seconds past the master password, the limit is 100")
        );
        assert_eq!(parsed(1_000, 2).refusal(&limits, 1_000), None);
        assert_eq!(
            parsed(1_000, 3).refusal(&limits, 1_000).as_deref(),
            Some("3 quick unlocks used, the limit is 3")
        );
        let unlimited = QuickUnlockLimits { max_unlocks: None, ..limits };
        assert_eq!(parsed(1_000, 50).refusal(&unlimited, 1_000), None);
        assert_eq!(parsed(1_300, 0).refusal(&limits, 1_000), None, "small clock skew is allowed");
        assert_eq!(
            parsed(1_301, 0).refusal(&limits, 1_000).as_deref(),
            Some("an envelope dated 301 seconds ahead of the clock")
        );
        assert_eq!(QuickUnlockLimits::default().max_age_seconds, 14 * 24 * 3600);
        assert_eq!(QuickUnlockLimits::default().max_unlocks, None);
    }

    #[test]
    fn error_messages_follow_the_house_form() {
        let errors = [
            QuickUnlockError::NotEnrolled.to_string(),
            QuickUnlockError::Cancelled.to_string(),
            QuickUnlockError::ProviderUnavailable { reason: "no Hello".into() }.to_string(),
            QuickUnlockError::ProviderFailed { reason: "boom".into() }.to_string(),
            QuickUnlockError::Invalidated { reason: "old".into() }.to_string(),
            ProviderError::Cancelled.to_string(),
            ProviderError::Unavailable { reason: "no Hello".into() }.to_string(),
            ProviderError::CredentialGone { reason: "reset".into() }.to_string(),
            ProviderError::Failed { reason: "boom".into() }.to_string(),
        ];
        for message in errors {
            assert!(
                message.starts_with('(')
                    && message.contains("): expected ")
                    && message.contains(" | received: "),
                "(error message): expected `(subject): expected … | received: …` | received: {message}"
            );
        }
        assert!(
            QuickUnlockError::Invalidated { reason: "old".into() }
                .to_string()
                .ends_with("it was deleted, unlock with the master password")
        );
    }

    #[test]
    fn the_fake_gives_a_stable_secret_per_credential_and_challenge() {
        let provider = FakeQuickUnlockProvider::new();
        let context = ProviderContext::default();
        assert_eq!(
            provider.derive(&CHALLENGE, &context).unwrap_err(),
            ProviderError::CredentialGone { reason: "the fake credential was deleted".into() }
        );
        let enrolled = provider.enrol(&CHALLENGE, &context).unwrap();
        assert_eq!(enrolled.len(), 64);
        let again = provider.derive(&CHALLENGE, &context).unwrap();
        assert_eq!(enrolled.expose(), again.expose());
        let other = provider.derive(&[8; CHALLENGE_LEN], &context).unwrap();
        assert_ne!(enrolled.expose(), other.expose());
        // A new enrolment is a new credential.
        let replaced = provider.enrol(&CHALLENGE, &context).unwrap();
        assert_ne!(enrolled.expose(), replaced.expose());
        assert_eq!((provider.enrols(), provider.derives()), (2, 3));
    }

    #[test]
    fn the_fake_fails_on_demand_and_records_the_window() {
        let provider = FakeQuickUnlockProvider::new();
        assert_eq!(provider.availability(), Availability::Available);
        let context = ProviderContext { window: Some(77), ..ProviderContext::default() };
        provider.enrol(&CHALLENGE, &context).unwrap();
        assert_eq!(provider.last_window(), Some(77));

        provider.fail_next_derive(ProviderError::Cancelled);
        assert_eq!(provider.derive(&CHALLENGE, &context).unwrap_err(), ProviderError::Cancelled);
        assert!(provider.derive(&CHALLENGE, &context).is_ok(), "the failure was one-shot");

        provider.set_unavailable("no Hello");
        assert_eq!(
            provider.availability(),
            Availability::Unavailable { reason: "no Hello".into() }
        );
        assert!(matches!(
            provider.derive(&CHALLENGE, &context),
            Err(ProviderError::Unavailable { .. })
        ));
        assert!(matches!(
            provider.enrol(&CHALLENGE, &context),
            Err(ProviderError::Unavailable { .. })
        ));
        provider.set_available();

        provider.set_secret_len(8);
        assert_eq!(provider.derive(&CHALLENGE, &context).unwrap().len(), 8);

        provider.lose_credential();
        assert!(matches!(
            provider.derive(&CHALLENGE, &context),
            Err(ProviderError::CredentialGone { .. })
        ));
        provider.forget();
        assert_eq!(provider.forgets(), 1);
    }
}
