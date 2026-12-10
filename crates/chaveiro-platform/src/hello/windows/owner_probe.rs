// SPDX-License-Identifier: GPL-3.0-or-later

//! Who owns the Windows Hello prompt, for issue 92: a probe to run by hand with the user at
//! the keyboard, and the read-only window queries it uses.
//!
//! Cancelling a pending signature returns `Cancelled` but can leave the prompt on screen,
//! even after the calling process exits. That was seen without a window. The probe asks
//! what happens with one: whether the prompt that `RequestSignForWindowAsync` opens for our
//! window is owned by it (`GetWindow(GW_OWNER)`), and whether destroying our own window
//! takes the prompt with it, as Windows does for the windows a window owns.
//!
//! The probe's own calls send the prompt's window no message and give it no input: they
//! read its class, process, owner, and whether it still exists. That is not the whole
//! effect on the prompt, though:
//!
//! - Signing is what opens the prompt, and Windows may bring it to the foreground.
//! - Step 3 destroys the probe's own window. If the prompt turns out to be owned by it,
//!   Windows destroys the prompt too. Finding out whether it does is the point of the step.
//! - A signature with no answer is cancelled, which Windows may or may not act on.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GA_ROOTOWNER,
    GW_OWNER, GetAncestor, GetClassNameW, GetWindow, IsWindow, IsWindowVisible, MSG, PM_REMOVE,
    PeekMessageW, RegisterClassExW, SW_SHOWNORMAL, ShowWindow, TranslateMessage, UnregisterClassW,
    WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};

use super::{HelloCancel, process_of, prompt_window, system_root, window_id_of};
use crate::win32::wide;

/// What the system says about one window, from queries that send it nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowFacts {
    /// The handle, as a number.
    handle: usize,
    /// Its window class.
    class: String,
    /// The process that drew it.
    process: Option<u32>,
    visible: bool,
}

/// The facts of `window`, a live handle.
fn facts_of(window: HWND) -> WindowFacts {
    let mut class = [0_u16; 256];
    // SAFETY: `class` is writable for its length, which the call is told; the call reads
    // the class of the handle and sends the window nothing.
    let length = unsafe { GetClassNameW(window, class.as_mut_ptr(), 256) };
    let length = usize::try_from(length).unwrap_or(0).min(class.len());
    WindowFacts {
        handle: window.addr(),
        class: String::from_utf16_lossy(class.get(..length).unwrap_or_default()),
        process: process_of(window),
        // SAFETY: the call takes a handle and only reads its style.
        visible: unsafe { IsWindowVisible(window) } != 0,
    }
}

/// The windows that own `window`, nearest first: its owner, the owner's owner, and so on,
/// up to `limit` of them.
fn owners_of(window: HWND, limit: usize) -> Vec<WindowFacts> {
    let mut owners = Vec::new();
    let mut current = window;
    while owners.len() < limit {
        // SAFETY: the call takes a handle and returns another or null; it sends nothing.
        current = unsafe { GetWindow(current, GW_OWNER) };
        if current.is_null() {
            break;
        }
        owners.push(facts_of(current));
    }
    owners
}

/// True while `window` names a window, without sending it anything.
fn still_exists(window: HWND) -> bool {
    // SAFETY: the call takes a handle and returns whether it names a window.
    unsafe { IsWindow(window) != 0 }
}

/// A plain top-level window of the calling thread, of a class of its own, for the probe
/// to put the prompt over. Destroyed, and its class removed, when dropped.
struct ProbeWindow {
    class: Vec<u16>,
    window: HWND,
}

impl ProbeWindow {
    /// Makes the window, titled `title`; `owner`, when given, owns it. Hidden until
    /// [`ProbeWindow::show`].
    fn open(title: &str, owner: Option<HWND>) -> Result<Self, String> {
        static NEXT_CLASS: AtomicU32 = AtomicU32::new(0);
        let label = format!(
            "chaveiro-owner-probe-{}-{}",
            std::process::id(),
            NEXT_CLASS.fetch_add(1, Ordering::Relaxed)
        );
        let class = wide(&label);
        // SAFETY: a null name selects the executable's module and has no other precondition.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let description = WNDCLASSEXW {
            cbSize: u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(u32::MAX),
            lpfnWndProc: Some(DefWindowProcW),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            ..WNDCLASSEXW::default()
        };
        // SAFETY: `description` is initialized and its NUL-terminated name outlives the call.
        if unsafe { RegisterClassExW(&raw const description) } == 0 {
            return Err(format!(
                "(RegisterClassExW): expected class {label} registered | received: {}",
                std::io::Error::last_os_error()
            ));
        }
        let title = wide(title);
        // SAFETY: the class is registered for `instance`; both strings are NUL-terminated
        // and outlive the call; the owner, when given, is a live window of this process.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                480,
                240,
                owner.unwrap_or(std::ptr::null_mut()),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            )
        };
        if window.is_null() {
            let error = std::io::Error::last_os_error();
            // SAFETY: the class was registered above with this name and instance.
            unsafe { UnregisterClassW(class.as_ptr(), instance) };
            return Err(format!("(CreateWindowExW): expected a window | received: {error}"));
        }
        Ok(Self { class, window })
    }

    /// The window's handle, as the signing call takes it.
    fn handle(&self) -> u64 {
        u64::try_from(self.window.addr()).unwrap_or(0)
    }

    fn show(&self) {
        // SAFETY: the window is live and belongs to this thread.
        unsafe { ShowWindow(self.window, SW_SHOWNORMAL) };
    }

    /// Destroys the window now, as a dialog that ends does.
    fn destroy(&mut self) {
        if !self.window.is_null() {
            // SAFETY: the window belongs to this thread and is destroyed once.
            unsafe { DestroyWindow(self.window) };
            self.window = std::ptr::null_mut();
        }
    }
}

impl Drop for ProbeWindow {
    fn drop(&mut self) {
        self.destroy();
        // SAFETY: a null name selects the executable's module and has no other precondition.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        // SAFETY: the class was registered with this name and instance, and its window is
        // gone.
        unsafe { UnregisterClassW(self.class.as_ptr(), instance) };
    }
}

/// Handles the messages waiting for this thread's windows, so they answer the system
/// while the probe waits.
fn pump_messages() {
    let mut message = MSG::default();
    // SAFETY: `message` is writable; a null window takes the messages of all of this
    // thread's windows, which are the probe's own.
    while unsafe { PeekMessageW(&raw mut message, std::ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
        // SAFETY: `message` was filled by PeekMessageW just above.
        unsafe { TranslateMessage(&raw const message) };
        // SAFETY: as above; it goes to the window procedure of one of this thread's windows.
        unsafe { DispatchMessageW(&raw const message) };
    }
}

/// Keeps this thread's windows answering for `duration`.
fn pump_for(duration: Duration) {
    let until = Instant::now() + duration;
    while Instant::now() < until {
        pump_messages();
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// How one signature of the probe ended.
type Signed = Arc<Mutex<Option<String>>>;

/// Signs with the credential `name` on a thread of its own, over the window `window` (an
/// `HWND`) when given, as the dialog does; the outcome lands in the returned slot.
fn sign_on_a_thread(name: &str, window: Option<u64>, cancel: &HelloCancel) -> Signed {
    let outcome: Signed = Arc::new(Mutex::new(None));
    let (name, slot, cancel) = (name.to_owned(), Arc::clone(&outcome), cancel.clone());
    std::thread::spawn(move || {
        let challenge: Vec<u8> = (0..32).collect();
        let result = super::open(&name)
            .and_then(|credential| super::sign(&credential, &challenge, window, &cancel));
        let said = match result {
            Ok(signature) => format!("signed ({} bytes)", signature.len()),
            Err(error) => format!("{error:?}"),
        };
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(said);
    });
    outcome
}

fn outcome_of(signed: &Signed) -> Option<String> {
    signed.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Waits up to `limit`, the probe's windows answering meanwhile, for Windows Hello's
/// prompt to show; returns its window.
fn wait_for_prompt(limit: Duration) -> Option<HWND> {
    let system_root = system_root()?;
    let mut seen = std::collections::HashMap::new();
    let until = Instant::now() + limit;
    while Instant::now() < until {
        pump_messages();
        if let Some(prompt) = prompt_window(&system_root, &mut seen) {
            return Some(prompt);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

/// Waits, the probe's windows answering meanwhile, for the signature to end. Asks Windows
/// to cancel it after `limit`, and gives up `after_cancel` later: a cancel can go unheeded
/// (issue 92), and the probe must still end and delete its key. The signing thread is then
/// left behind; the test process ends it.
fn wait_for_outcome(
    signed: &Signed,
    cancel: &HelloCancel,
    limit: Duration,
    after_cancel: Duration,
) -> String {
    let until = Instant::now() + limit;
    let mut cancelled_at = None;
    loop {
        if let Some(outcome) = outcome_of(signed) {
            return outcome;
        }
        let now = Instant::now();
        match cancelled_at {
            None if now >= until => {
                eprintln!("   no answer in {limit:?}: the probe cancels the signature");
                cancel.cancel();
                cancelled_at = Some(now);
            }
            Some(at) if now.duration_since(at) >= after_cancel => {
                return format!("no completion {after_cancel:?} after the cancel");
            }
            _ => {}
        }
        pump_for(Duration::from_millis(50));
    }
}

/// Prints what the probe can read of the prompt `prompt`, against the window it was asked
/// over (`ours`, 0 for none).
fn report_prompt(prompt: HWND, ours: usize) {
    let facts = facts_of(prompt);
    eprintln!("   prompt window: {facts:?}");
    let owners = owners_of(prompt, 8);
    if owners.is_empty() {
        eprintln!("   GetWindow(GW_OWNER): no owner");
    }
    for (level, owner) in owners.iter().enumerate() {
        let mine = if owner.handle == ours { " <- the probe's window" } else { "" };
        eprintln!("   owner {}: {owner:?}{mine}", level + 1);
    }
    // SAFETY: the call takes a handle and returns another; it sends nothing.
    let root = unsafe { GetAncestor(prompt, GA_ROOTOWNER) }.addr();
    eprintln!("   GetAncestor(GA_ROOTOWNER): {root:#x}");
    let owned_by_us = ours != 0 && owners.first().is_some_and(|owner| owner.handle == ours);
    eprintln!(
        "   owned by the probe's window: {}",
        if ours == 0 { "n/a (no window passed)".to_owned() } else { owned_by_us.to_string() }
    );
}

/// Deletes the probe's credential however the probe ends.
struct ForgetOnDrop(String);

impl Drop for ForgetOnDrop {
    fn drop(&mut self) {
        match super::forget(&self.0) {
            Ok(()) => eprintln!("done: the test key {} is deleted", self.0),
            Err(error) => eprintln!("could not delete the test key {}: {error:?}", self.0),
        }
    }
}

/// The owner probe for issue 92. Never in CI: it shows up to four real Windows Hello
/// prompts and waits for the user. Run it at the keyboard:
///
/// ```text
/// $env:CHAVEIRO_TEST_WINDOWS_HELLO = '1'
/// cargo nextest run -p chaveiro-platform --no-capture -E 'test(probe_who_owns)'
/// ```
///
/// Named so that the smoke test's filter, `test(real_windows_hello)`, does not pick it up.
/// It makes a test key of its own and deletes it at the end; it touches no other key.
#[test]
fn probe_who_owns_the_windows_hello_prompt() {
    if std::env::var_os("CHAVEIRO_TEST_WINDOWS_HELLO").as_deref() != Some("1".as_ref()) {
        return;
    }
    let name = format!("chaveiro-quick-unlock-owner-probe-{}", std::process::id());
    eprintln!("Windows Hello owner probe, process {}", std::process::id());
    eprintln!("(1/4) Approve the Windows Hello prompt that creates the test key {name}.");
    super::create(&name, &HelloCancel::new()).unwrap_or_else(|error| {
        panic!("(create {name}): expected the key made | received: {error:?}")
    });
    let _forget = ForgetOnDrop(name.clone());
    let wait = Duration::from_secs(30);
    let answer_limit = Duration::from_secs(120);
    let after_cancel = Duration::from_secs(20);
    let outcome = |signed: &Signed, cancel: &HelloCancel| {
        wait_for_outcome(signed, cancel, answer_limit, after_cancel)
    };

    eprintln!(
        "(2/4) A window titled \"chaveiro owner probe\" opens, then a Windows Hello prompt over \
         it. Do not answer the prompt until the probe prints what it found, then press Cancel \
         on it."
    );
    let window = ProbeWindow::open("chaveiro owner probe", None).unwrap_or_else(|e| panic!("{e}"));
    window.show();
    pump_for(Duration::from_millis(500));
    let ours = window.window.addr();
    eprintln!(
        "   probe window: {:?}, WindowId {:?}",
        facts_of(window.window),
        window_id_of(window.handle())
    );
    let cancel = HelloCancel::new();
    let signed = sign_on_a_thread(&name, Some(window.handle()), &cancel);
    match wait_for_prompt(wait) {
        Some(prompt) => report_prompt(prompt, ours),
        None => eprintln!("   no Windows Hello prompt window found in {wait:?}"),
    }
    eprintln!("   now press Cancel on the Windows Hello prompt.");
    eprintln!("   outcome: {}", outcome(&signed, &cancel));
    drop(window);

    eprintln!(
        "(3/4) Another probe window and prompt. Do not answer the prompt: once the probe prints \
         what it found, it destroys its own window, as a dialog that ends does. The Windows \
         Hello prompt may disappear with it; that is what this step looks for. Watch whether \
         it does."
    );
    let mut window =
        ProbeWindow::open("chaveiro owner probe", None).unwrap_or_else(|e| panic!("{e}"));
    window.show();
    pump_for(Duration::from_millis(500));
    let ours = window.window.addr();
    let cancel = HelloCancel::new();
    let signed = sign_on_a_thread(&name, Some(window.handle()), &cancel);
    if let Some(prompt) = wait_for_prompt(wait) {
        report_prompt(prompt, ours);
        pump_for(Duration::from_secs(2));
        eprintln!("   the probe destroys its own window now");
        window.destroy();
        pump_for(Duration::from_secs(3));
        let gone = !still_exists(prompt);
        eprintln!(
            "   3 s after the probe's window went, the prompt's window {}",
            if gone { "is gone" } else { "still exists" }
        );
        if !gone {
            eprintln!("   now press Cancel on the Windows Hello prompt.");
        }
    } else {
        eprintln!(
            "   no Windows Hello prompt window found in {wait:?}; press Cancel on it if one shows"
        );
    }
    eprintln!("   outcome: {}", outcome(&signed, &cancel));
    drop(window);

    eprintln!(
        "(4/4) A Windows Hello prompt without a window, as the smoke test asks it. Do not \
         answer it until the probe prints what it found, then press Cancel on it."
    );
    let cancel = HelloCancel::new();
    let signed = sign_on_a_thread(&name, None, &cancel);
    match wait_for_prompt(wait) {
        Some(prompt) => report_prompt(prompt, 0),
        None => eprintln!("   no Windows Hello prompt window found in {wait:?}"),
    }
    eprintln!("   now press Cancel on the Windows Hello prompt.");
    eprintln!("   outcome: {}", outcome(&signed, &cancel));
}

#[test]
fn the_owners_of_a_window_are_read_nearest_first() {
    let owner = ProbeWindow::open("chaveiro probe owner", None).unwrap_or_else(|e| panic!("{e}"));
    let owned = ProbeWindow::open("chaveiro probe owned", Some(owner.window))
        .unwrap_or_else(|e| panic!("{e}"));
    let facts = facts_of(owner.window);
    let class =
        String::from_utf16_lossy(owner.class.split_last().map_or(&[][..], |(_, name)| name));
    assert_eq!(
        (facts.class.as_str(), facts.process, facts.visible),
        (class.as_str(), Some(std::process::id()), false),
        "(probe window): expected (class, process, visible) as the right value | received: \
         the left value"
    );
    assert_eq!(
        owners_of(owned.window, 8),
        std::slice::from_ref(&facts),
        "(owned window): expected its owner as the right value | received: the left value"
    );
    assert_eq!(
        owners_of(owner.window, 8),
        [],
        "(top window): expected no owner | received: the left value"
    );
    assert_eq!(
        owners_of(owned.window, 0),
        [],
        "(limit 0): expected nothing read | received: the left value"
    );
    assert!(
        still_exists(owned.window),
        "(owned window): expected it to exist | received: IsWindow says it does not"
    );
}

#[test]
fn destroying_an_owner_takes_the_window_it_owns() {
    // What the probe asks of Windows Hello's prompt, shown on windows of this thread.
    let mut owner =
        ProbeWindow::open("chaveiro probe owner", None).unwrap_or_else(|e| panic!("{e}"));
    let owned = ProbeWindow::open("chaveiro probe owned", Some(owner.window))
        .unwrap_or_else(|e| panic!("{e}"));
    owner.destroy();
    pump_messages();
    assert!(
        !still_exists(owned.window),
        "(owned window after its owner was destroyed): expected gone | received: still there"
    );
}

#[test]
fn a_signature_that_cannot_start_reports_why() {
    // A name nothing created: opening it fails before any prompt.
    let missing = format!("chaveiro-test-missing-{}", std::process::id());
    let cancel = HelloCancel::new();
    let signed = sign_on_a_thread(&missing, None, &cancel);
    let outcome = wait_for_outcome(&signed, &cancel, Duration::from_secs(30), Duration::ZERO);
    assert!(
        outcome == "NotFound" || outcome.starts_with("Unavailable"),
        "(sign with {missing}): expected NotFound, or Unavailable without Windows Hello | \
         received: {outcome}"
    );
    assert!(!cancel.is_cancelled(), "(failed signature): expected no cancel needed");
}

#[test]
fn a_signature_that_ignores_its_cancel_is_given_up_on() {
    // A slot no thread fills: a signature whose cancel Windows does not act on.
    let never: Signed = Arc::new(Mutex::new(None));
    let cancel = HelloCancel::new();
    let started = Instant::now();
    let outcome = wait_for_outcome(&never, &cancel, Duration::ZERO, Duration::from_millis(100));
    assert_eq!(
        (outcome.as_str(), cancel.is_cancelled()),
        ("no completion 100ms after the cancel", true),
        "(signature that never ends): expected (outcome, cancelled)"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "(signature that never ends): expected the wait over in under 5 s | received: {:?}",
        started.elapsed()
    );
}

#[test]
fn no_prompt_is_found_in_no_time() {
    // The test drives no prompt; another program's could be up, so only the wait's end is
    // checked.
    let started = Instant::now();
    let _ = wait_for_prompt(Duration::ZERO);
    pump_for(Duration::from_millis(20));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "(no wait): expected under 5 s | received: {:?}",
        started.elapsed()
    );
}

#[test]
fn the_report_reads_an_own_window_and_the_test_key_is_forgotten_when_missing() {
    let owner = ProbeWindow::open("chaveiro probe owner", None).unwrap_or_else(|e| panic!("{e}"));
    let owned = ProbeWindow::open("chaveiro probe owned", Some(owner.window))
        .unwrap_or_else(|e| panic!("{e}"));
    // Prints only; it must not fail on a window that is not Windows Hello's.
    report_prompt(owned.window, owner.window.addr());
    report_prompt(owner.window, 0);
    // Deleting a key that is not there is fine: dropping the guard must not panic.
    drop(ForgetOnDrop(format!("chaveiro-test-missing-{}", std::process::id())));
    assert!(
        still_exists(owned.window),
        "(window reported on): expected it untouched | received: IsWindow says it is gone"
    );
}
