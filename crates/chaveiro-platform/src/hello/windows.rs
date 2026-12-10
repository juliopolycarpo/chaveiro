// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows Hello through WinRT's `KeyCredentialManager`, plus the window-aware signing call
//! the `windows` crate does not generate, and the nudge that brings the prompt forward.

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ::windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialOperationResult,
    KeyCredentialRetrievalResult, KeyCredentialStatus,
};
use ::windows::Storage::Streams::{DataReader, DataWriter, IBuffer};
use ::windows::core::{
    GUID, HRESULT, HSTRING, IInspectable_Vtbl, IUnknown, Interface, RuntimeType,
};
use chaveiro_core::secret::SecretBytes;
use chaveiro_peercred::ProcessInfo;
use windows_future::IAsyncOperation;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowExW, GetForegroundWindow, GetSystemMetrics, GetWindowThreadProcessId,
    IsWindowVisible, SM_REMOTESESSION, SetForegroundWindow,
};

use super::{HelloAvailability, HelloCancel, HelloError};
use crate::win32::wide;

pub(super) fn in_remote_session() -> bool {
    // SAFETY: the call takes an index and returns a number.
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

pub(super) fn availability() -> HelloAvailability {
    if in_remote_session() {
        return HelloAvailability::Unavailable {
            reason: "Windows Hello does not work in a remote desktop session".to_owned(),
        };
    }
    match KeyCredentialManager::IsSupportedAsync().and_then(|operation| operation.join()) {
        Ok(true) => HelloAvailability::Available,
        Ok(false) => HelloAvailability::Unavailable {
            reason: "Windows Hello is not set up for this account".to_owned(),
        },
        Err(error) => HelloAvailability::Unavailable {
            reason: format!("Windows could not say whether Windows Hello is set up ({error})"),
        },
    }
}

pub(super) fn create(name: &str, cancel: &HelloCancel) -> Result<KeyCredential, HelloError> {
    let operation = KeyCredentialManager::RequestCreateAsync(
        &HSTRING::from(name),
        // A credential left by an earlier enrolment, whose envelope is gone, is replaced.
        KeyCredentialCreationOption::ReplaceExisting,
    )
    .map_err(|error| failed("RequestCreateAsync", &error))?;
    let result = prompting(operation, cancel)?;
    credential_of(&result)
}

pub(super) fn open(name: &str) -> Result<KeyCredential, HelloError> {
    let result = KeyCredentialManager::OpenAsync(&HSTRING::from(name))
        .and_then(|operation| operation.join())
        .map_err(|error| failed("OpenAsync", &error))?;
    credential_of(&result)
}

pub(super) fn forget(name: &str) -> Result<(), HelloError> {
    let deleted = KeyCredentialManager::DeleteAsync(&HSTRING::from(name))
        .and_then(|operation| operation.join());
    let Err(error) = deleted else {
        return Ok(());
    };
    // Which error a missing credential gives is not documented; asking whether it is there
    // is. Without Windows Hello there is nothing to forget either.
    match open(name) {
        Err(HelloError::NotFound | HelloError::Unavailable { .. }) => Ok(()),
        _ => Err(failed("DeleteAsync", &error)),
    }
}

pub(super) fn sign(
    credential: &KeyCredential,
    challenge: &[u8],
    window: Option<u64>,
    cancel: &HelloCancel,
) -> Result<SecretBytes, HelloError> {
    let data = buffer_of(challenge).map_err(|error| failed("DataWriter", &error))?;
    // The window-aware call exists from Windows 11 24H2 on; before it, the plain one.
    let operation = match window.map(|window| sign_for_window(credential, window, &data)) {
        Some(Ok(operation)) => operation,
        Some(Err(_)) | None => credential
            .RequestSignAsync(&data)
            .map_err(|error| failed("RequestSignAsync", &error))?,
    };
    let result = prompting(operation, cancel)?;
    check(result.Status().map_err(|error| failed("RequestSignAsync", &error))?)?;
    let signature = result.Result().map_err(|error| failed("RequestSignAsync", &error))?;
    bytes_of(&signature).map_err(|error| failed("DataReader", &error))
}

/// `IKeyCredentialWithWindow`, from `Windows.Security.Credentials.h` in the Windows SDK
/// 10.0.26100, which the `windows` crate 0.62 does not generate. A `KeyCredential` answers
/// to it on Windows 11 24H2 and later.
const IID_KEY_CREDENTIAL_WITH_WINDOW: GUID =
    GUID::from_u128(0x050d_eb3b_b19c_4635_9df6_5650_d66c_62b1);

/// The vtable of `IKeyCredentialWithWindow`: the six methods of `IInspectable` (three of
/// `IUnknown`, three of its own), then its single method. The order is the ABI.
#[repr(C)]
struct KeyCredentialWithWindowVtbl {
    base: IInspectable_Vtbl,
    /// `RequestSignForWindowAsync(WindowId, IBuffer, IAsyncOperation<KeyCredentialOperationResult>**)`.
    /// `WindowId` is a struct of one `UINT64`, the `HWND`, passed by value like the integer.
    request_sign_for_window_async:
        unsafe extern "system" fn(*mut c_void, u64, *mut c_void, *mut *mut c_void) -> HRESULT,
}

/// Starts `RequestSignForWindowAsync`, which puts the prompt over `window`.
fn sign_for_window(
    credential: &KeyCredential,
    window: u64,
    data: &IBuffer,
) -> ::windows::core::Result<IAsyncOperation<KeyCredentialOperationResult>> {
    let mut raw = std::ptr::null_mut();
    // SAFETY: `query` is QueryInterface with an IID and an out-pointer; on success `raw` is
    // a reference to the interface that this function now owns.
    unsafe { credential.query(&IID_KEY_CREDENTIAL_WITH_WINDOW, &raw mut raw) }.ok()?;
    // Holds the reference so that it is released on every path out.
    // SAFETY: `raw` is the owned, non-null reference the successful query returned.
    let with_window = unsafe { IUnknown::from_raw(raw) };
    // SAFETY: a COM object's first field is its vtable pointer.
    let vtable = unsafe { *raw.cast::<*const KeyCredentialWithWindowVtbl>() };
    // SAFETY: for this IID the vtable has the layout of `KeyCredentialWithWindowVtbl`, and
    // it lives as long as the object, which `with_window` keeps alive.
    let vtable = unsafe { &*vtable };
    let mut operation = std::ptr::null_mut();
    // SAFETY: the arguments follow the ABI declaration above: `raw` is the interface the
    // method belongs to, `data` stays alive for the call, `operation` is writable.
    unsafe {
        (vtable.request_sign_for_window_async)(raw, window, data.as_raw(), &raw mut operation)
    }
    .ok()?;
    drop(with_window);
    // SAFETY: a successful call returned an owned `IAsyncOperation` of this result type.
    Ok(unsafe { IAsyncOperation::from_raw(operation) })
}

/// Waits for an operation that may show the Hello prompt, cancellable through `cancel`,
/// with the prompt brought forward while it runs.
fn prompting<T: RuntimeType + 'static>(
    operation: IAsyncOperation<T>,
    cancel: &HelloCancel,
) -> Result<T, HelloError> {
    let canceller = operation.clone();
    if !cancel.attach(Box::new(move || {
        // A call that finished meanwhile refuses to cancel, which is fine.
        let _ = canceller.Cancel();
    })) {
        let _ = operation.Cancel();
        return Err(HelloError::Cancelled);
    }
    let nudge = Nudge::start();
    let outcome = operation.join();
    drop(nudge);
    cancel.detach();
    if cancel.is_cancelled() {
        return Err(HelloError::Cancelled);
    }
    outcome.map_err(|error| failed("Windows Hello", &error))
}

fn credential_of(result: &KeyCredentialRetrievalResult) -> Result<KeyCredential, HelloError> {
    check(result.Status().map_err(|error| failed("KeyCredentialRetrievalResult", &error))?)?;
    result.Credential().map_err(|error| failed("KeyCredentialRetrievalResult", &error))
}

/// The error a status other than success stands for.
fn check(status: KeyCredentialStatus) -> Result<(), HelloError> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled => Err(HelloError::Cancelled),
        KeyCredentialStatus::UserPrefersPassword => Err(HelloError::PrefersPassword),
        KeyCredentialStatus::NotFound => Err(HelloError::NotFound),
        KeyCredentialStatus::SecurityDeviceLocked => Err(HelloError::Unavailable {
            reason: "the security chip is locked after too many attempts".to_owned(),
        }),
        other => Err(HelloError::Failed {
            reason: format!(
                "(Windows Hello): expected success | received: status {}",
                status_name(other)
            ),
        }),
    }
}

fn status_name(status: KeyCredentialStatus) -> String {
    match status {
        KeyCredentialStatus::UnknownError => "UnknownError".to_owned(),
        KeyCredentialStatus::CredentialAlreadyExists => "CredentialAlreadyExists".to_owned(),
        other => other.0.to_string(),
    }
}

fn failed(call: &str, error: &::windows::core::Error) -> HelloError {
    HelloError::Failed { reason: format!("({call}): expected success | received: {error}") }
}

fn buffer_of(bytes: &[u8]) -> ::windows::core::Result<IBuffer> {
    let writer = DataWriter::new()?;
    writer.WriteBytes(bytes)?;
    writer.DetachBuffer()
}

fn bytes_of(buffer: &IBuffer) -> ::windows::core::Result<SecretBytes> {
    let reader = DataReader::FromBuffer(buffer)?;
    let length = usize::try_from(buffer.Length()?).unwrap_or(0);
    let mut bytes = vec![0_u8; length];
    reader.ReadBytes(&mut bytes)?;
    Ok(SecretBytes::new(bytes))
}

/// Window class of the Windows Hello prompt.
const PROMPT_WINDOW_CLASS: &str = "Credential Dialog Xaml Host";

/// The program that draws the Windows Hello prompt.
const PROMPT_PROGRAM: &str = "CredentialUIBroker.exe";

/// How long the prompt is looked for. It shows within a second; a user who has not
/// answered by then has seen it.
const NUDGE_FOR: Duration = Duration::from_secs(8);

const NUDGE_EVERY: Duration = Duration::from_millis(50);

/// Brings the Windows Hello prompt to the front while it runs.
///
/// Windows opens the prompt behind the window in front for one to three seconds, even
/// with the window-aware call: the user would look at chaveiro's dialog while the prompt
/// waits under it. The nudge looks for the prompt's window (by its class, and only one the
/// system's credential program drew) and gives it the keyboard, but only while the window
/// in front is one of this process: it moves the keyboard from chaveiro's own dialog to
/// the prompt, never from a program the user switched to.
struct Nudge {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Nudge {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("hello-nudge".into())
            .spawn(move || nudge_until(&flag))
            .ok();
        Self { stop, thread }
    }
}

impl Drop for Nudge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn nudge_until(stop: &AtomicBool) {
    // SAFETY: the call takes no arguments.
    let own = unsafe { GetCurrentProcessId() };
    let started = Instant::now();
    // Whether each process seen drawing a prompt-class window is the credential program.
    let mut is_prompt_program = HashMap::new();
    while !stop.load(Ordering::SeqCst) && started.elapsed() < NUDGE_FOR {
        std::thread::sleep(NUDGE_EVERY);
        // SAFETY: the call takes no arguments and returns a window handle or null.
        let foreground = unsafe { GetForegroundWindow() };
        let Some(prompt) = prompt_window(&mut is_prompt_program) else {
            continue;
        };
        if prompt == foreground {
            return;
        }
        if process_of(foreground) != Some(own) {
            // The user is somewhere else; leave the keyboard there.
            return;
        }
        // SAFETY: `prompt` is a handle the system just reported; one that closed meanwhile
        // makes the call fail.
        unsafe { SetForegroundWindow(prompt) };
    }
}

/// A visible window of the prompt's class drawn by the credential program.
fn prompt_window(is_prompt_program: &mut HashMap<u32, bool>) -> Option<HWND> {
    let class = wide(PROMPT_WINDOW_CLASS);
    let mut after: HWND = std::ptr::null_mut();
    loop {
        // SAFETY: `class` is NUL-terminated and outlives the call; a null parent searches
        // the top-level windows, after `after` (null: from the first).
        after =
            unsafe { FindWindowExW(std::ptr::null_mut(), after, class.as_ptr(), std::ptr::null()) };
        if after.is_null() {
            return None;
        }
        // SAFETY: `after` is a live handle the system just returned.
        if unsafe { IsWindowVisible(after) } == 0 {
            continue;
        }
        let Some(process) = process_of(after) else {
            continue;
        };
        let drawn_by_prompt_program = *is_prompt_program.entry(process).or_insert_with(|| {
            ProcessInfo::of(process)
                .is_ok_and(|info| info.name.eq_ignore_ascii_case(PROMPT_PROGRAM))
        });
        if drawn_by_prompt_program {
            return Some(after);
        }
    }
}

fn process_of(window: HWND) -> Option<u32> {
    if window.is_null() {
        return None;
    }
    let mut process = 0_u32;
    // SAFETY: `window` came from the system and `process` is a writable u32.
    unsafe { GetWindowThreadProcessId(window, &raw mut process) };
    (process != 0).then_some(process)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_to_what_the_user_did() {
        assert_eq!(check(KeyCredentialStatus::Success), Ok(()));
        assert_eq!(check(KeyCredentialStatus::UserCanceled), Err(HelloError::Cancelled));
        assert_eq!(
            check(KeyCredentialStatus::UserPrefersPassword),
            Err(HelloError::PrefersPassword)
        );
        assert_eq!(check(KeyCredentialStatus::NotFound), Err(HelloError::NotFound));
        assert!(matches!(
            check(KeyCredentialStatus::SecurityDeviceLocked),
            Err(HelloError::Unavailable { .. })
        ));
        assert_eq!(
            check(KeyCredentialStatus::UnknownError),
            Err(HelloError::Failed {
                reason: "(Windows Hello): expected success | received: status UnknownError".into()
            })
        );
        assert_eq!(
            check(KeyCredentialStatus(42)),
            Err(HelloError::Failed {
                reason: "(Windows Hello): expected success | received: status 42".into()
            })
        );
    }

    #[test]
    fn bytes_round_trip_through_a_buffer() {
        let bytes: Vec<u8> = (0..=255).collect();
        let buffer = buffer_of(&bytes).unwrap();
        assert_eq!(bytes_of(&buffer).unwrap().expose(), bytes.as_slice());
        assert!(bytes_of(&buffer_of(&[]).unwrap()).unwrap().is_empty());
    }

    #[test]
    fn no_prompt_window_is_found_without_a_prompt() {
        // The test drives no prompt; another program's could be on screen, so only the
        // search's safety is checked: it ends, and anything it finds is the credential
        // program's.
        let mut seen = HashMap::new();
        if let Some(window) = prompt_window(&mut seen) {
            let process = process_of(window).unwrap();
            assert_eq!(seen.get(&process), Some(&true));
        }
    }

    #[test]
    fn the_nudge_stops_when_asked() {
        let started = Instant::now();
        drop(Nudge::start());
        assert!(
            started.elapsed() < NUDGE_FOR,
            "(nudge stop): expected well under {NUDGE_FOR:?} | received: {:?}",
            started.elapsed()
        );
    }
}
