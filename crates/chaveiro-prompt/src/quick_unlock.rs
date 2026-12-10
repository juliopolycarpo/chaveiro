// SPDX-License-Identifier: GPL-3.0-or-later

//! The Windows Hello check of a quick unlock: what the dialog asks the system for, and
//! what it tells the daemon came of it.
//!
//! The system sits behind [`HelloSystem`], so every path is tested with a fake;
//! [`WindowsHello`] is the real one.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_core::quick_unlock::CREDENTIAL_PREFIX;
use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::hello::{self, HelloCancel, HelloError};
use chaveiro_prompt_proto::{QuickUnlock, QuickUnlockAnswer, QuickUnlockMode, Secret};

/// What the dialog shows while Windows Hello is up.
pub const WAITING: &str = "Waiting for Windows Hello\u{2026}";

/// The button that gives up on Windows Hello for the password field.
pub const USE_PASSWORD: &str = "Use master password";

/// A key the system keeps, ready to sign.
pub trait HelloKey {
    /// Signs `challenge`; the system shows its prompt over `window` (an `HWND`).
    ///
    /// # Errors
    ///
    /// As the system or the user answered.
    fn sign(
        &self,
        challenge: &[u8],
        window: Option<u64>,
        cancel: &HelloCancel,
    ) -> Result<SecretBytes, HelloError>;
}

/// The system's store of keys: Windows Hello, or a fake.
pub trait HelloSystem: Send + Sync {
    /// The key `credential`. Shows nothing.
    ///
    /// # Errors
    ///
    /// [`HelloError::NotFound`] when there is none.
    fn open(&self, credential: &str) -> Result<Box<dyn HelloKey>, HelloError>;

    /// Makes the key `credential`, replacing one of that name. The system may show its
    /// prompt.
    ///
    /// # Errors
    ///
    /// As the system or the user answered.
    fn create(
        &self,
        credential: &str,
        cancel: &HelloCancel,
    ) -> Result<Box<dyn HelloKey>, HelloError>;
}

/// Runs `check` against `system` and says how it ended, for the response.
///
/// An unlock signs with the key there is. Turning quick unlock on signs with the key
/// there is too, or a new one when there is none: replacing a key that works would break
/// the quick unlock in force should the password typed with it be wrong. It signs twice
/// and refuses keys whose two signatures differ, which could never open what they sealed.
#[must_use]
pub fn run(
    system: &dyn HelloSystem,
    check: &QuickUnlock,
    window: Option<u64>,
    cancel: &HelloCancel,
) -> QuickUnlockAnswer {
    match signature(system, check, window, cancel) {
        Ok(signature) => QuickUnlockAnswer::Signed { signature: encode(&signature) },
        Err(error) => answer_for(error),
    }
}

fn signature(
    system: &dyn HelloSystem,
    check: &QuickUnlock,
    window: Option<u64>,
    cancel: &HelloCancel,
) -> Result<SecretBytes, HelloError> {
    let credential = check.credential.as_str();
    // The daemon names only keys of its own; a request for another program's key is not
    // one it sent.
    if !credential.starts_with(CREDENTIAL_PREFIX) {
        return Err(HelloError::Failed {
            reason: format!(
                "(credential): expected a name starting {CREDENTIAL_PREFIX} | received: \
                 {credential:?}"
            ),
        });
    }
    let challenge = STANDARD.decode(&check.challenge).map_err(|error| HelloError::Failed {
        reason: format!("(challenge): expected standard base64 | received: {error}"),
    })?;
    match check.mode {
        QuickUnlockMode::Unlock => system.open(credential)?.sign(&challenge, window, cancel),
        QuickUnlockMode::Enrol => {
            let key = match system.open(credential) {
                Err(HelloError::NotFound) => system.create(credential, cancel)?,
                opened => opened?,
            };
            let first = key.sign(&challenge, window, cancel)?;
            let second = key.sign(&challenge, window, cancel)?;
            if first.expose() != second.expose() {
                return Err(HelloError::Failed {
                    reason: "(Windows Hello signatures): expected the same signature twice | \
                             received: two different ones"
                        .to_owned(),
                });
            }
            Ok(first)
        }
    }
}

fn answer_for(error: HelloError) -> QuickUnlockAnswer {
    match error {
        HelloError::Cancelled | HelloError::PrefersPassword => QuickUnlockAnswer::Cancelled,
        HelloError::NotFound => {
            QuickUnlockAnswer::CredentialGone { reason: HelloError::NotFound.to_string() }
        }
        HelloError::Unavailable { reason } => QuickUnlockAnswer::Unavailable { reason },
        HelloError::Failed { reason } => QuickUnlockAnswer::Failed { reason },
    }
}

/// The signature as the response carries it: padded standard base64, written into a string
/// sized up front so no reallocation leaves a copy behind, and wiped with the [`Secret`].
fn encode(signature: &SecretBytes) -> Secret {
    let mut text = String::with_capacity(signature.len().div_ceil(3) * 4);
    STANDARD.encode_string(signature.expose(), &mut text);
    Secret::new(text)
}

/// The dialog's checks across one request: which run is current, and the signature kept
/// from turning quick unlock on.
///
/// Each run gets a number and a [`HelloCancel`] of its own. A run the user gave up on (the
/// "Use master password" button, or closing the dialog) is cancelled and its number
/// retired, so its result, which may still arrive, changes nothing.
#[derive(Debug, Default)]
pub struct Checks {
    run: u64,
    cancel: HelloCancel,
    /// A signature from turning quick unlock on, kept for the next try after the daemon
    /// refused the password typed with it: the user is not asked for Windows Hello twice.
    kept: Option<QuickUnlockAnswer>,
}

impl Checks {
    /// No run yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a run: its number, and the handle that cancels it.
    pub fn start(&mut self) -> (u64, HelloCancel) {
        self.cancel.cancel();
        self.run += 1;
        self.cancel = HelloCancel::new();
        (self.run, self.cancel.clone())
    }

    /// Gives up on the current run.
    pub fn abandon(&mut self) {
        self.cancel.cancel();
        self.run += 1;
    }

    /// Run `run` ended with `answer`: the answer to send, or `None` for a run given up on.
    /// A signature is kept for the next try.
    pub fn finished(&mut self, run: u64, answer: QuickUnlockAnswer) -> Option<QuickUnlockAnswer> {
        if run != self.run || self.cancel.is_cancelled() {
            return None;
        }
        if matches!(answer, QuickUnlockAnswer::Signed { .. }) {
            self.kept = Some(answer.clone());
        }
        Some(answer)
    }

    /// The signature kept from an earlier run, if any.
    #[must_use]
    pub fn kept(&self) -> Option<QuickUnlockAnswer> {
        self.kept.clone()
    }
}

/// Windows Hello, through `chaveiro-platform`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsHello;

impl HelloKey for hello::HelloCredential {
    fn sign(
        &self,
        challenge: &[u8],
        window: Option<u64>,
        cancel: &HelloCancel,
    ) -> Result<SecretBytes, HelloError> {
        Self::sign(self, challenge, window, cancel)
    }
}

impl HelloSystem for WindowsHello {
    fn open(&self, credential: &str) -> Result<Box<dyn HelloKey>, HelloError> {
        Ok(Box::new(hello::open(credential)?))
    }

    fn create(
        &self,
        credential: &str,
        cancel: &HelloCancel,
    ) -> Result<Box<dyn HelloKey>, HelloError> {
        Ok(Box::new(hello::create(credential, cancel)?))
    }
}

/// A Windows Hello for the tests: it signs with a digest of the challenge and records what
/// it was asked.
#[cfg(test)]
pub(crate) mod fake {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    /// A Windows Hello that signs with a keyed digest and records what it was asked, for the
    /// tests of the dialog.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct FakeHello(Arc<Mutex<FakeHelloState>>);

    #[derive(Debug, Default)]
    struct FakeHelloState {
        /// Names of the keys there are, each with the generation it was made in.
        keys: Vec<(String, u8)>,
        /// What the next signature gives instead of one.
        fail_next: Option<HelloError>,
        /// Every second signature differs from the first, as a key that is not deterministic.
        unstable: bool,
        signatures: u32,
        creates: u32,
        windows: Vec<Option<u64>>,
    }

    impl FakeHello {
        /// A system with no keys.
        #[must_use]
        pub(crate) fn new() -> Self {
            Self::default()
        }

        /// A system that has the key `credential` already.
        #[must_use]
        pub(crate) fn with_key(credential: &str) -> Self {
            let fake = Self::new();
            fake.state().keys.push((credential.to_owned(), 1));
            fake
        }

        /// The next signature fails with `error`.
        pub(crate) fn fail_next(&self, error: HelloError) {
            self.state().fail_next = Some(error);
        }

        /// Makes every key sign differently each time.
        pub(crate) fn make_unstable(&self) {
            self.state().unstable = true;
        }

        /// How many signatures were asked for, and how many keys made.
        #[must_use]
        pub(crate) fn counts(&self) -> (u32, u32) {
            let state = self.state();
            (state.signatures, state.creates)
        }

        /// The window each signature was asked over.
        #[must_use]
        pub(crate) fn windows(&self) -> Vec<Option<u64>> {
            self.state().windows.clone()
        }

        fn state(&self) -> std::sync::MutexGuard<'_, FakeHelloState> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    struct FakeKey {
        system: FakeHello,
        generation: u8,
    }

    impl HelloKey for FakeKey {
        fn sign(
            &self,
            challenge: &[u8],
            window: Option<u64>,
            cancel: &HelloCancel,
        ) -> Result<SecretBytes, HelloError> {
            let mut state = self.system.state();
            state.signatures += 1;
            state.windows.push(window);
            if cancel.is_cancelled() {
                return Err(HelloError::Cancelled);
            }
            if let Some(error) = state.fail_next.take() {
                return Err(error);
            }
            let salt =
                if state.unstable { u8::try_from(state.signatures % 2).unwrap_or(0) } else { 0 };
            // 256 bytes, as Windows Hello's RSA-2048 signatures are.
            let bytes = (0..256_usize)
                .map(|index| {
                    let byte = challenge.get(index % challenge.len().max(1)).copied().unwrap_or(0);
                    byte ^ self.generation ^ salt ^ u8::try_from(index % 251).unwrap_or(0)
                })
                .collect();
            Ok(SecretBytes::new(bytes))
        }
    }

    impl HelloSystem for FakeHello {
        fn open(&self, credential: &str) -> Result<Box<dyn HelloKey>, HelloError> {
            let generation = self
                .state()
                .keys
                .iter()
                .find(|(name, _)| name == credential)
                .map(|(_, generation)| *generation)
                .ok_or(HelloError::NotFound)?;
            Ok(Box::new(FakeKey { system: self.clone(), generation }))
        }

        fn create(
            &self,
            credential: &str,
            cancel: &HelloCancel,
        ) -> Result<Box<dyn HelloKey>, HelloError> {
            if cancel.is_cancelled() {
                return Err(HelloError::Cancelled);
            }
            let generation = {
                let mut state = self.state();
                state.creates += 1;
                state.keys.retain(|(name, _)| name != credential);
                let generation = u8::try_from(state.creates % 200).unwrap_or(0) + 1;
                state.keys.push((credential.to_owned(), generation));
                generation
            };
            Ok(Box::new(FakeKey { system: self.clone(), generation }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeHello;
    use super::*;

    const CREDENTIAL: &str = "chaveiro-quick-unlock-0123456789abcdef";

    fn check(mode: QuickUnlockMode) -> QuickUnlock {
        QuickUnlock { mode, credential: CREDENTIAL.into(), challenge: STANDARD.encode([7_u8; 32]) }
    }

    fn signature_of(answer: &QuickUnlockAnswer) -> Vec<u8> {
        match answer {
            QuickUnlockAnswer::Signed { signature } => STANDARD.decode(signature.expose()).unwrap(),
            other => panic!("(answer): expected a signature | received: {other:?}"),
        }
    }

    #[test]
    fn an_unlock_signs_with_the_key_there_is_over_the_dialog() {
        let hello = FakeHello::with_key(CREDENTIAL);
        let answer = run(&hello, &check(QuickUnlockMode::Unlock), Some(42), &HelloCancel::new());
        assert_eq!(signature_of(&answer).len(), 256);
        assert_eq!(hello.counts(), (1, 0));
        assert_eq!(hello.windows(), [Some(42)]);
    }

    #[test]
    fn an_unlock_without_the_key_says_it_is_gone_and_makes_none() {
        let hello = FakeHello::new();
        let answer = run(&hello, &check(QuickUnlockMode::Unlock), None, &HelloCancel::new());
        assert_eq!(
            answer,
            QuickUnlockAnswer::CredentialGone {
                reason: "the Windows Hello credential is gone".into()
            }
        );
        assert_eq!(hello.counts(), (0, 0));
    }

    #[test]
    fn turning_it_on_signs_twice_and_keeps_a_key_that_is_there() {
        let made = FakeHello::new();
        let answer = run(&made, &check(QuickUnlockMode::Enrol), None, &HelloCancel::new());
        assert_eq!(made.counts(), (2, 1), "(no key): expected one made and two signatures");
        let unlock = run(&made, &check(QuickUnlockMode::Unlock), None, &HelloCancel::new());
        assert_eq!(signature_of(&unlock), signature_of(&answer), "(unlock after enrolment)");

        let kept = FakeHello::with_key(CREDENTIAL);
        let again = run(&kept, &check(QuickUnlockMode::Enrol), None, &HelloCancel::new());
        assert!(matches!(again, QuickUnlockAnswer::Signed { .. }));
        assert_eq!(kept.counts(), (2, 0), "(key there): expected it kept, not replaced");
    }

    #[test]
    fn a_key_that_signs_differently_each_time_is_refused() {
        let hello = FakeHello::new();
        hello.make_unstable();
        let answer = run(&hello, &check(QuickUnlockMode::Enrol), None, &HelloCancel::new());
        assert_eq!(
            answer,
            QuickUnlockAnswer::Failed {
                reason: "(Windows Hello signatures): expected the same signature twice | \
                         received: two different ones"
                    .into()
            }
        );
    }

    #[test]
    fn each_system_error_has_its_answer() {
        let cases = [
            (HelloError::Cancelled, QuickUnlockAnswer::Cancelled),
            (HelloError::PrefersPassword, QuickUnlockAnswer::Cancelled),
            (
                HelloError::Unavailable { reason: "locked".into() },
                QuickUnlockAnswer::Unavailable { reason: "locked".into() },
            ),
            (
                HelloError::Failed { reason: "broken".into() },
                QuickUnlockAnswer::Failed { reason: "broken".into() },
            ),
        ];
        for (error, expected) in cases {
            let hello = FakeHello::with_key(CREDENTIAL);
            hello.fail_next(error.clone());
            let answer = run(&hello, &check(QuickUnlockMode::Unlock), None, &HelloCancel::new());
            assert_eq!(answer, expected, "(system error {error:?})");
        }
    }

    #[test]
    fn a_cancelled_check_asks_nothing_more() {
        let hello = FakeHello::new();
        let cancel = HelloCancel::new();
        cancel.cancel();
        let answer = run(&hello, &check(QuickUnlockMode::Enrol), None, &cancel);
        assert_eq!(answer, QuickUnlockAnswer::Cancelled);
        assert_eq!(hello.counts(), (0, 0));
    }

    #[test]
    fn a_foreign_credential_or_a_garbled_challenge_is_refused_before_the_system_is_asked() {
        let hello = FakeHello::with_key("someone-elses-key");
        let foreign = QuickUnlock {
            credential: "someone-elses-key".into(),
            ..check(QuickUnlockMode::Unlock)
        };
        let answer = run(&hello, &foreign, None, &HelloCancel::new());
        assert_eq!(
            answer,
            QuickUnlockAnswer::Failed {
                reason: "(credential): expected a name starting chaveiro-quick-unlock- | \
                         received: \"someone-elses-key\""
                    .into()
            }
        );
        let garbled =
            QuickUnlock { challenge: "not base64!".into(), ..check(QuickUnlockMode::Unlock) };
        let answer = run(&hello, &garbled, None, &HelloCancel::new());
        assert!(
            matches!(&answer, QuickUnlockAnswer::Failed { reason } if reason.starts_with("(challenge): expected standard base64")),
            "(garbled challenge): received {answer:?}"
        );
        assert_eq!(hello.counts(), (0, 0));
    }

    #[test]
    fn a_run_given_up_on_or_replaced_changes_nothing_and_a_signature_is_kept() {
        let mut checks = Checks::new();
        assert_eq!(checks.kept(), None);
        let (first, first_cancel) = checks.start();
        checks.abandon();
        assert!(first_cancel.is_cancelled(), "(abandoned run): expected its prompt closed");
        assert_eq!(checks.finished(first, QuickUnlockAnswer::Cancelled), None);

        let (second, second_cancel) = checks.start();
        let (third, _) = checks.start();
        assert!(second_cancel.is_cancelled(), "(replaced run): expected its prompt closed");
        let signed = QuickUnlockAnswer::Signed { signature: Secret::new("c2lnbmVk".into()) };
        assert_eq!(checks.finished(second, signed.clone()), None, "(replaced run)");
        assert_eq!(checks.kept(), None);

        assert_eq!(checks.finished(third, signed.clone()), Some(signed.clone()));
        assert_eq!(checks.kept(), Some(signed));
        let (fourth, _) = checks.start();
        let failed = QuickUnlockAnswer::Failed { reason: "no camera".into() };
        assert_eq!(checks.finished(fourth, failed.clone()), Some(failed));
        assert!(checks.kept().is_some(), "(failed run): expected the earlier signature kept");
    }

    #[test]
    fn the_signature_travels_as_padded_base64() {
        let secret = encode(&SecretBytes::new(vec![0xff, 0x00]));
        assert_eq!(secret.expose(), "/wA=");
    }
}
