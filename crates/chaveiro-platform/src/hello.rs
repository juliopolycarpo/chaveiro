// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows Hello, for quick unlock.
//!
//! Windows keeps a key pair per user and name (`KeyCredentialManager`), guarded by the
//! user's face, fingerprint or Windows PIN. Signing a challenge with it shows the Windows
//! Hello prompt; the signature is deterministic (RSA-2048, PKCS #1 v1.5), so signing the
//! same challenge again gives the same 256 bytes, which is what makes it usable as a key.
//!
//! The credential is bound to the user and the name, not to the program: any program that
//! runs as the user can ask for a signature with the same name, and gets it if the user
//! approves the prompt. `docs/security.md` says what that means for quick unlock.
//!
//! Elsewhere, [`availability`] says [`HelloAvailability::NotSupported`] and every call
//! fails with [`HelloError::Unavailable`].

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use chaveiro_core::secret::SecretBytes;

#[cfg(windows)]
mod windows;

/// Longest accepted credential name, in bytes.
pub const MAX_NAME_LENGTH: usize = 64;

/// Why Windows Hello cannot be asked in a remote desktop session.
pub const REMOTE_SESSION: &str = "Windows Hello does not work in a remote desktop session";

/// Whether Windows Hello can be asked now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloAvailability {
    /// It can.
    Available,
    /// This system has no Windows Hello.
    NotSupported,
    /// Windows Hello exists here but cannot be asked now; `reason` says why, for the user.
    Unavailable {
        /// Why, as a sentence fragment such as "this is a remote desktop session".
        reason: String,
    },
}

/// Why a Windows Hello call did not give what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloError {
    /// The user closed the prompt, or [`HelloCancel::cancel`] cancelled the call.
    Cancelled,
    /// The user chose to type a password instead.
    PrefersPassword,
    /// No credential has this name.
    NotFound,
    /// Windows Hello cannot be asked now; `reason` says why.
    Unavailable {
        /// Why, for the user.
        reason: String,
    },
    /// Anything else, as the system put it.
    Failed {
        /// What failed.
        reason: String,
    },
}

impl fmt::Display for HelloError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Windows Hello was cancelled"),
            Self::PrefersPassword => f.write_str("the password was chosen instead"),
            Self::NotFound => f.write_str("the Windows Hello credential is gone"),
            Self::Unavailable { reason } | Self::Failed { reason } => f.write_str(reason),
        }
    }
}

impl std::error::Error for HelloError {}

/// Whether Windows Hello can be asked now: set up for this user, and not in a remote
/// desktop session, where its prompt cannot use the camera or the fingerprint reader of
/// the machine the user sits at.
///
/// Shows nothing. Asking the system takes 15 to 80 ms, so callers on a hot path use
/// [`in_remote_session`] and leave the rest to the prompt.
#[must_use]
pub fn availability() -> HelloAvailability {
    #[cfg(windows)]
    {
        windows::availability()
    }
    #[cfg(not(windows))]
    {
        HelloAvailability::NotSupported
    }
}

/// True in a remote desktop session. A single system call.
#[must_use]
pub fn in_remote_session() -> bool {
    #[cfg(windows)]
    {
        windows::in_remote_session()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// True while a Windows Hello prompt is on screen: a visible window of its class, drawn by
/// `%SystemRoot%\System32\CredentialUIBroker.exe`. Any program's prompt counts, not only this
/// one's. Only reads windows; sends them nothing. Always false elsewhere.
#[must_use]
pub fn prompt_on_screen() -> bool {
    #[cfg(windows)]
    {
        windows::prompt_on_screen()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Where the Windows Hello prompt is on screen, when one is: the rectangle of the window
/// [`prompt_on_screen`] finds, in desktop coordinates. Only reads windows, as it does. `None`
/// when no prompt is up, and always elsewhere than Windows.
#[must_use]
pub fn prompt_rect() -> Option<crate::screen::ScreenRect> {
    #[cfg(windows)]
    {
        windows::prompt_rect()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Creates the credential `name`, replacing one that has the name already. Windows may show
/// the Hello prompt for it.
///
/// # Errors
///
/// [`HelloError::Failed`] for a name outside `[a-z0-9-]`, up to [`MAX_NAME_LENGTH`], and in
/// a test run (see [`credentials::TEST_RUN_VARIABLE`](crate::credentials::TEST_RUN_VARIABLE))
/// for one that is not a [`credentials::test_namespace`](crate::credentials::test_namespace)
/// key; the others as the system or the user answered.
pub fn create(name: &str, cancel: &HelloCancel) -> Result<HelloCredential, HelloError> {
    refuse_real_name_in_a_test_run(name)?;
    check_name(name)?;
    #[cfg(windows)]
    {
        windows::create(name, cancel).map(|inner| HelloCredential { inner })
    }
    #[cfg(not(windows))]
    {
        let _ = cancel;
        Err(not_supported())
    }
}

/// Opens the credential `name`. Shows nothing.
///
/// # Errors
///
/// [`HelloError::NotFound`] when there is none; [`HelloError::Failed`] for a name outside
/// the rules of [`create`].
pub fn open(name: &str) -> Result<HelloCredential, HelloError> {
    refuse_real_name_in_a_test_run(name)?;
    check_name(name)?;
    #[cfg(windows)]
    {
        windows::open(name).map(|inner| HelloCredential { inner })
    }
    #[cfg(not(windows))]
    {
        Err(not_supported())
    }
}

/// Deletes the credential `name`. A credential that is not there is not an error, and
/// neither is a system without Windows Hello: there is nothing to forget.
///
/// # Errors
///
/// [`HelloError::Failed`] for a name outside the rules of [`create`], or when the
/// credential is still there afterwards.
pub fn forget(name: &str) -> Result<(), HelloError> {
    refuse_real_name_in_a_test_run(name)?;
    check_name(name)?;
    #[cfg(windows)]
    {
        windows::forget(name)
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// A Windows Hello credential, ready to sign.
pub struct HelloCredential {
    #[cfg(windows)]
    inner: ::windows::Security::Credentials::KeyCredential,
    // No value exists elsewhere: `open` and `create` always fail there.
    #[cfg(not(windows))]
    inner: std::convert::Infallible,
}

impl HelloCredential {
    /// Signs `challenge`, which shows the Windows Hello prompt.
    ///
    /// `window` is the window the prompt belongs to (its `HWND`), which Windows puts the
    /// prompt over; without one the prompt opens on its own. Either way Windows may open it
    /// behind the window in front for a second or two, so while it runs, and only while a
    /// window of this process is the one in front, the prompt is brought forward.
    ///
    /// # Errors
    ///
    /// As the system or the user answered; [`HelloError::Cancelled`] after
    /// [`HelloCancel::cancel`].
    pub fn sign(
        &self,
        challenge: &[u8],
        window: Option<u64>,
        cancel: &HelloCancel,
    ) -> Result<SecretBytes, HelloError> {
        #[cfg(windows)]
        {
            windows::sign(&self.inner, challenge, window, cancel)
        }
        #[cfg(not(windows))]
        {
            let _ = (challenge, window, cancel);
            match self.inner {}
        }
    }
}

impl fmt::Debug for HelloCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HelloCredential")
    }
}

/// Cancels a Windows Hello call from another thread, as the dialog does when it ends while
/// the prompt's thread waits.
///
/// The call then returns [`HelloError::Cancelled`], but Windows 11 may leave its prompt on
/// screen, even after this process exits, until the user closes it (issue 92). Treat it as
/// a best effort, never as a way to take the prompt away.
///
/// Once cancelled it stays so: every later call with it fails with
/// [`HelloError::Cancelled`] without asking.
#[derive(Clone, Default)]
pub struct HelloCancel(Arc<CancelState>);

#[derive(Default)]
struct CancelState {
    cancelled: AtomicBool,
    /// Cancels the call in progress, if any.
    running: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl HelloCancel {
    /// A handle that has not been cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels the call in progress, if any, and every later one.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        let running = self.0.running.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(cancel) = running {
            cancel();
        }
    }

    /// Whether [`HelloCancel::cancel`] was called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
    }

    /// Registers the call now in progress, or returns `false` if the handle was cancelled
    /// already, in which case the caller cancels it itself. Checked under the lock, so a
    /// [`HelloCancel::cancel`] that runs meanwhile either sees the call or is seen.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn attach(&self, cancel: Box<dyn Fn() + Send>) -> bool {
        let mut running = self.0.running.lock().unwrap_or_else(PoisonError::into_inner);
        if self.is_cancelled() {
            return false;
        }
        *running = Some(cancel);
        true
    }

    /// Forgets the call that finished.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn detach(&self) {
        self.0.running.lock().unwrap_or_else(PoisonError::into_inner).take();
    }
}

impl fmt::Debug for HelloCancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelloCancel").field("cancelled", &self.is_cancelled()).finish()
    }
}

/// Names are `[a-z0-9-]+` up to [`MAX_NAME_LENGTH`] bytes: the credential names chaveiro
/// makes, and nothing a typo or another program's name could turn into.
/// What is wrong with asking Windows for the key `name` in a run that is (`under_test`) or
/// is not a test run: a key of a real install, `chaveiro-quick-unlock-<id>` or
/// `chaveiro-<16 hex>-quick-unlock-<id>`, is the user's, whatever test reaches for it.
fn name_problem(name: &str, under_test: bool) -> Option<HelloError> {
    (under_test && !name.starts_with(crate::credentials::TEST_NAMESPACE_PREFIX)).then(|| {
        HelloError::Failed {
            reason: format!(
                "(Windows Hello credential name): expected one starting with {} in a test run | \
                 received: {name:?}, which is a key of a real install",
                crate::credentials::TEST_NAMESPACE_PREFIX
            ),
        }
    })
}

/// Refuses a key that is not a test's own while this is a test run
/// (`credentials::is_test_run`), before Windows is asked for it, so
/// no test can sign with, replace or delete a real install's quick unlock key.
fn refuse_real_name_in_a_test_run(name: &str) -> Result<(), HelloError> {
    name_problem(name, crate::credentials::is_test_run()).map_or(Ok(()), Err)
}

fn check_name(name: &str) -> Result<(), HelloError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME_LENGTH
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if valid {
        return Ok(());
    }
    Err(HelloError::Failed {
        reason: format!(
            "(Windows Hello credential name): expected [a-z0-9-], 1 to {MAX_NAME_LENGTH} bytes \
             | received: {name:?}"
        ),
    })
}

#[cfg(not(windows))]
fn not_supported() -> HelloError {
    HelloError::Unavailable { reason: chaveiro_core::quick_unlock::NOT_SUPPORTED.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_outside_the_rules_are_refused_before_the_system_is_asked() {
        let long = "a".repeat(MAX_NAME_LENGTH + 1);
        let expected = |name: &str| HelloError::Failed {
            reason: format!(
                "(Windows Hello credential name): expected [a-z0-9-], 1 to 64 bytes | received: \
                 {name:?}"
            ),
        };
        assert_eq!(check_name(""), Err(expected("")));
        for name in ["Upper", "with space", "dots.are.out", "under_score", long.as_str()] {
            assert_eq!(check_name(name), Err(expected(name)), "(check_name {name:?})");
            // In a test run only a test's own key gets as far as the rules.
            let marked = format!("{}{name}", crate::credentials::TEST_NAMESPACE_PREFIX);
            assert_eq!(open(&marked).unwrap_err(), expected(&marked), "(open {marked:?})");
            assert_eq!(forget(&marked).unwrap_err(), expected(&marked), "(forget {marked:?})");
        }
        assert_eq!(check_name(&"a".repeat(MAX_NAME_LENGTH)), Ok(()));
        assert_eq!(check_name("chaveiro-quick-unlock-0123456789abcdef"), Ok(()));
    }

    /// Regression for issue #109: the key of a real install,
    /// `chaveiro[-<16 hex>]-quick-unlock-<id>`, was open to any test that built the name.
    /// The check comes before Windows is asked, so these calls never reach a real key and
    /// show no prompt, on any system.
    #[test]
    fn a_test_run_refuses_a_hello_key_that_is_not_a_test_one_before_asking_windows() {
        let cancel = HelloCancel::new();
        for name in [
            "chaveiro-quick-unlock-0123456789abcdef",
            "chaveiro-0123456789abcdef-quick-unlock-0123456789abcdef",
            "chaveiro-testing-quick-unlock-0123456789abcdef",
            "other",
        ] {
            let expected = name_problem(name, true).unwrap();
            let HelloError::Failed { reason } = &expected else {
                panic!("(name_problem {name:?}): expected Failed | received: {expected:?}");
            };
            assert!(
                reason.contains("expected one starting with chaveiro-test-")
                    && reason.contains(&format!("received: {name:?}")),
                "(name_problem {name:?}): expected the prefix and the name | received: {reason}"
            );
            assert_eq!(open(name).unwrap_err(), expected, "(open {name:?})");
            assert_eq!(forget(name).unwrap_err(), expected, "(forget {name:?})");
            assert_eq!(create(name, &cancel).unwrap_err(), expected, "(create {name:?})");
        }
        // A test's own key passes the check, and outside a test run nothing is refused.
        let own = format!(
            "{}label-quick-unlock-0123456789abcdef",
            crate::credentials::TEST_NAMESPACE_PREFIX
        );
        assert_eq!(name_problem(&own, true), None, "(name_problem {own:?}): expected none");
        assert_eq!(name_problem("chaveiro-quick-unlock-0123456789abcdef", false), None);
    }

    #[test]
    fn a_cancelled_handle_refuses_new_calls_and_cancels_the_running_one() {
        let cancel = HelloCancel::new();
        let calls = Arc::new(Mutex::new(0));
        let counter = Arc::clone(&calls);
        assert!(cancel.attach(Box::new(move || *counter.lock().unwrap() += 1)));
        let other = cancel.clone();
        other.cancel();
        assert!(cancel.is_cancelled());
        assert_eq!(*calls.lock().unwrap(), 1, "(running call): expected it cancelled once");
        other.cancel();
        assert_eq!(*calls.lock().unwrap(), 1, "(second cancel): expected nothing more");
        assert!(!cancel.attach(Box::new(|| {})), "(attach after cancel): expected refused");
        cancel.detach();
        assert_eq!(format!("{cancel:?}"), "HelloCancel { cancelled: true }");
    }

    #[test]
    fn a_finished_call_is_not_cancelled_later() {
        let cancel = HelloCancel::new();
        let called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&called);
        assert!(cancel.attach(Box::new(move || flag.store(true, Ordering::SeqCst))));
        cancel.detach();
        cancel.cancel();
        assert!(!called.load(Ordering::SeqCst), "(detached call): expected left alone");
    }

    #[test]
    fn errors_print_for_the_user() {
        assert_eq!(HelloError::Cancelled.to_string(), "Windows Hello was cancelled");
        assert_eq!(HelloError::PrefersPassword.to_string(), "the password was chosen instead");
        assert_eq!(HelloError::NotFound.to_string(), "the Windows Hello credential is gone");
        let reason = "Windows Hello is not set up".to_owned();
        assert_eq!(HelloError::Unavailable { reason: reason.clone() }.to_string(), reason);
    }

    #[test]
    fn a_credential_that_does_not_exist_is_not_found_and_forgetting_it_is_fine() {
        // A name nothing created. Opening and deleting a missing credential show no prompt.
        let name = format!("chaveiro-test-missing-{}", std::process::id());
        let opened = open(&name).unwrap_err();
        // A Windows without Hello set up, such as a CI runner, may say so instead.
        let expected = if cfg!(windows) {
            matches!(opened, HelloError::NotFound | HelloError::Unavailable { .. })
        } else {
            opened == HelloError::Unavailable { reason: "not supported on this system yet".into() }
        };
        assert!(
            expected,
            "(open {name}): expected NotFound, or Unavailable without Windows Hello | \
             received: {opened:?}"
        );
        assert_eq!(forget(&name), Ok(()), "(forget {name})");
    }

    #[test]
    fn availability_matches_the_system() {
        let availability = availability();
        if cfg!(windows) {
            assert_ne!(availability, HelloAvailability::NotSupported);
        } else {
            assert_eq!(availability, HelloAvailability::NotSupported);
            assert!(!in_remote_session());
            assert!(!prompt_on_screen(), "(prompt on screen): expected none without Windows");
            assert_eq!(prompt_rect(), None, "(prompt rectangle): expected none without Windows");
        }
    }

    /// Runs against the real Windows Hello, with up to five prompts. Never in CI: set
    /// `CHAVEIRO_TEST_WINDOWS_HELLO=1` and sit at the keyboard.
    ///
    /// ```text
    /// $env:CHAVEIRO_TEST_WINDOWS_HELLO = '1'
    /// cargo nextest run -p chaveiro-platform --no-capture -E 'test(real_windows_hello)'
    /// ```
    #[cfg(windows)]
    #[test]
    fn real_windows_hello_signs_alike_cancels_and_forgets() {
        if std::env::var_os("CHAVEIRO_TEST_WINDOWS_HELLO").as_deref() != Some("1".as_ref()) {
            return;
        }
        let name = format!("chaveiro-quick-unlock-smoke-{}", std::process::id());
        let challenge: Vec<u8> = (0..32).collect();
        let none = HelloCancel::new();
        eprintln!("(1/3) approve the Windows Hello prompts to create {name} and sign twice");
        let credential = create(&name, &none).unwrap();
        let first = credential.sign(&challenge, None, &none).unwrap();
        let second = credential.sign(&challenge, None, &none).unwrap();
        assert_eq!(first.len(), 256, "(signature): expected 256 bytes");
        assert_eq!(first.expose(), second.expose(), "(signatures): expected identical");

        eprintln!("(2/3) approve once more: the credential opened again");
        let again = open(&name).unwrap().sign(&challenge, None, &none).unwrap();
        assert_eq!(again.expose(), first.expose(), "(reopened): expected the same signature");

        eprintln!(
            "(3/3) do not approve: the test cancels this prompt after 3 s. Windows may leave it \
             on screen (issue 92); close it yourself then"
        );
        let cancel = HelloCancel::new();
        let closer = cancel.clone();
        let timer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(3));
            closer.cancel();
        });
        let cancelled = open(&name).unwrap().sign(&challenge, None, &cancel);
        timer.join().unwrap();
        assert_eq!(cancelled.unwrap_err(), HelloError::Cancelled);

        forget(&name).unwrap();
        assert_eq!(open(&name).unwrap_err(), HelloError::NotFound, "(after forget)");
        eprintln!("done: {name} is deleted");
    }
}
