// SPDX-License-Identifier: GPL-3.0-or-later

//! A Windows Hello for the tests: it signs with a digest of the challenge and records what
//! it was asked.
//!
//! The library's tests use it as `quick_unlock::fake`, and the executable's tests include
//! this file by path, as the dialog's own fake: the library's test-only items are not built
//! into the library the executable links. Either parent must have [`HelloKey`] and
//! [`HelloSystem`] in scope.

use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::hello::{HelloCancel, HelloError};

use super::{HelloKey, HelloSystem};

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
    /// Signatures wait until they are cancelled or answered, as a prompt the user has not
    /// answered yet does.
    holds: bool,
    /// How the user answered the held prompt: `Ok` approves it, `Err` is what the
    /// signature fails with. Taken by the signature that waits.
    answer: Option<Result<(), HelloError>>,
    /// Signatures that waited and were cancelled.
    cancelled_while_held: u32,
    signatures: u32,
    creates: u32,
    windows: Vec<Option<u64>>,
}

/// The longest a held signature waits to be cancelled, so a test that fails to cancel it
/// does not leave its thread behind for good.
const LONGEST_HOLD: Duration = Duration::from_secs(10);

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

    /// Makes every signature wait until it is cancelled, then fail as cancelled, or until
    /// [`FakeHello::answer_held`].
    pub(crate) fn hold_signatures(&self) {
        self.state().holds = true;
    }

    /// The user answers the prompt of the signature that waits: `Ok` approves it, and `Err`
    /// (such as [`HelloError::Cancelled`] for the prompt's Cancel button) fails it.
    pub(crate) fn answer_held(&self, answer: Result<(), HelloError>) {
        self.state().answer = Some(answer);
    }

    /// How many held signatures were cancelled.
    #[must_use]
    pub(crate) fn cancelled_while_held(&self) -> u32 {
        self.state().cancelled_while_held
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
        if state.holds {
            // Waits without the state locked, so the test can read the counts meanwhile.
            drop(state);
            let started = Instant::now();
            let answer = loop {
                if cancel.is_cancelled() {
                    self.system.state().cancelled_while_held += 1;
                    return Err(HelloError::Cancelled);
                }
                if let Some(answer) = self.system.state().answer.take() {
                    break answer;
                }
                if started.elapsed() >= LONGEST_HOLD {
                    return Err(HelloError::Failed {
                        reason: format!(
                            "(fake Windows Hello): expected the held signature cancelled or \
                             answered | received: neither in {LONGEST_HOLD:?}"
                        ),
                    });
                }
                thread::sleep(Duration::from_millis(2));
            };
            answer?;
            state = self.system.state();
        }
        if cancel.is_cancelled() {
            return Err(HelloError::Cancelled);
        }
        if let Some(error) = state.fail_next.take() {
            return Err(error);
        }
        let salt = if state.unstable { u8::try_from(state.signatures % 2).unwrap_or(0) } else { 0 };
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
