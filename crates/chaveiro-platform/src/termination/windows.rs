// SPDX-License-Identifier: GPL-3.0-or-later

//! Console control events: Ctrl+C, Ctrl+Break, a closed console, logoff and shutdown.
//!
//! The system calls the handler on a thread it creates for the purpose, so the handler may
//! do ordinary work. A process without a console receives none of these; it learns about
//! the end of the session from its window messages.

#![allow(unsafe_code)]

use std::io;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};
use windows_sys::core::BOOL;

use super::{Termination, dispatch};

/// How long the handler holds a request the system will not wait on. The system ends the
/// process when the handler returns, or by itself after about five seconds; the program
/// ends sooner when its clean-up is done.
const LAST_WORDS: Duration = Duration::from_secs(3);

pub(super) fn listen() -> io::Result<()> {
    // SAFETY: `console_event` has the signature the system expects and stays valid for the
    // life of the process.
    if unsafe { SetConsoleCtrlHandler(Some(console_event), 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What a console control event asks for.
fn termination_for(event: u32) -> Option<Termination> {
    match event {
        CTRL_C_EVENT => Some(Termination::Interrupt),
        CTRL_BREAK_EVENT => Some(Termination::Terminate),
        CTRL_CLOSE_EVENT => Some(Termination::Hangup),
        CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => Some(Termination::SessionEnd),
        _ => None,
    }
}

/// Whether the system ends the process as soon as the handler for `termination` returns.
fn ends_when_handler_returns(termination: Termination) -> bool {
    matches!(termination, Termination::Hangup | Termination::SessionEnd)
}

/// The handler. Returns nonzero for an event it took care of.
unsafe extern "system" fn console_event(event: u32) -> BOOL {
    let Some(termination) = termination_for(event) else {
        return 0;
    };
    dispatch(termination);
    if ends_when_handler_returns(termination) {
        // The program is cleaning up on another thread and exits when it is done.
        thread::sleep(LAST_WORDS);
    }
    1
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::super::on_termination;
    use super::*;

    #[test]
    fn console_events_map_to_what_they_ask_for() {
        assert_eq!(termination_for(CTRL_C_EVENT), Some(Termination::Interrupt));
        assert_eq!(termination_for(CTRL_BREAK_EVENT), Some(Termination::Terminate));
        assert_eq!(termination_for(CTRL_CLOSE_EVENT), Some(Termination::Hangup));
        assert_eq!(termination_for(CTRL_LOGOFF_EVENT), Some(Termination::SessionEnd));
        assert_eq!(termination_for(CTRL_SHUTDOWN_EVENT), Some(Termination::SessionEnd));
        assert_eq!(termination_for(99), None);
    }

    #[test]
    fn only_requests_the_system_will_not_wait_on_hold_the_handler() {
        assert!(!ends_when_handler_returns(Termination::Interrupt));
        assert!(!ends_when_handler_returns(Termination::Terminate));
        assert!(ends_when_handler_returns(Termination::Hangup));
        assert!(ends_when_handler_returns(Termination::SessionEnd));
    }

    // One test for the whole flow: the registration is process-wide and happens once. The
    // handler is called directly, because a real Ctrl+C would go to every process that
    // shares the console, the test runner included.
    #[test]
    fn an_event_reaches_the_callback() {
        let (seen, requests) = mpsc::channel();
        on_termination(move |termination| {
            let _ = seen.send(termination);
        })
        .unwrap();

        // SAFETY: the handler only reads its argument.
        let handled = unsafe { console_event(CTRL_C_EVENT) };
        assert_eq!(handled, 1, "(Ctrl+C): expected it handled");
        assert_eq!(requests.try_recv(), Ok(Termination::Interrupt));

        // SAFETY: as above.
        let unknown = unsafe { console_event(99) };
        assert_eq!(unknown, 0, "(event 99): expected it left to the next handler");
        assert!(requests.try_recv().is_err(), "(event 99): expected no call");

        let second = on_termination(|_| {}).unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::AlreadyExists, "received: {second}");
    }
}
