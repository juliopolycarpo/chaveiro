// SPDX-License-Identifier: GPL-3.0-or-later

//! Hearing that the system wants the process to end, in time to clean up.
//!
//! Left alone, `SIGTERM` or Ctrl+C kills a process where it stands: sockets stay behind on
//! disk and secrets stay in memory until the pages are reused. [`on_termination`] turns
//! those requests into a call on an ordinary thread, where the program may do anything.

use std::fmt;
use std::io;
use std::sync::OnceLock;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// How the system asked the process to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    /// Ctrl+C in the terminal: `SIGINT`, or the console's Ctrl+C event.
    Interrupt,
    /// A polite request to end, as `kill` and service managers send: `SIGTERM`, or the
    /// console's Ctrl+Break event.
    Terminate,
    /// The terminal went away: `SIGHUP`, or the console window was closed.
    Hangup,
    /// The user is logging off or the machine is shutting down. Windows consoles only;
    /// elsewhere the session manager sends [`Termination::Terminate`].
    SessionEnd,
}

impl fmt::Display for Termination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Interrupt => "interrupted from the terminal",
            Self::Terminate => "asked to terminate",
            Self::Hangup => "the terminal closed",
            Self::SessionEnd => "the session is ending",
        })
    }
}

/// What to call when the system asks. Set once: the listeners below are process-wide.
static CALLBACK: OnceLock<Box<dyn Fn(Termination) + Send + Sync>> = OnceLock::new();

/// Calls `callback` whenever the system asks this process to end, instead of letting the
/// request kill it. The process then ends when the program decides to.
///
/// The callback runs on a thread of its own, never inside a signal handler, and may be
/// called more than once: a user who presses Ctrl+C twice asks twice. On Windows a closed
/// console, a logoff and a shutdown give the process a few seconds and then end it whatever
/// it is doing.
///
/// # Errors
///
/// A second registration in the same process, or the system refusing the listener.
pub fn on_termination(callback: impl Fn(Termination) + Send + Sync + 'static) -> io::Result<()> {
    if CALLBACK.set(Box::new(callback)).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "(termination callback): expected one registration per process | received: a second one",
        ));
    }
    listen()
}

/// Hands `termination` to the registered callback.
fn dispatch(termination: Termination) {
    if let Some(callback) = CALLBACK.get() {
        callback(termination);
    }
}

#[cfg(unix)]
use unix::listen;
#[cfg(windows)]
use windows::listen;

#[cfg(not(any(unix, windows)))]
fn listen() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "(termination requests): expected a Unix or Windows system | received: another one",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_request_says_what_happened() {
        let cases = [
            (Termination::Interrupt, "interrupted from the terminal"),
            (Termination::Terminate, "asked to terminate"),
            (Termination::Hangup, "the terminal closed"),
            (Termination::SessionEnd, "the session is ending"),
        ];
        for (termination, expected) in cases {
            assert_eq!(termination.to_string(), expected);
        }
    }
}
