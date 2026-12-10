// SPDX-License-Identifier: MIT OR Apache-2.0

//! Screen lock, sleep and logout events from the OS session.
//!
//! A program that holds secrets for the user, such as an SSH agent, should forget or re-lock
//! them when the user walks away. [`SessionMonitor`] reports the moments that matter as
//! [`SessionEvent`]s, on a background thread, until it is dropped:
//!
//! - Windows: a hidden top-level window that receives `WM_WTSSESSION_CHANGE` (lock, unlock,
//!   logoff, and the disconnects and reconnects of Remote Desktop and fast user switching),
//!   `WM_POWERBROADCAST` (suspend, resume) and `WM_ENDSESSION`.
//! - Linux: logind on the system bus (`PrepareForSleep`, `PrepareForShutdown`,
//!   `SessionRemoved`, and the caller's session `Lock`, `Unlock` and `LockedHint`), and the
//!   freedesktop and GNOME screen savers on the session bus. The crate speaks just enough
//!   D-Bus for this itself.
//! - macOS: the `com.apple.screenIsLocked` and `com.apple.screenIsUnlocked` distributed
//!   notifications (undocumented), IOKit system power messages for sleep and wake, and the
//!   console user in the SystemConfiguration dynamic store for fast user switching. There
//!   is no logout event: a logout hands the console to the login window and reports
//!   [`SessionEvent::Locked`].
//!
//! Other platforms compile, and [`SessionMonitor::start`] returns
//! [`std::io::ErrorKind::Unsupported`] there.
//!
//! Events are hints for tightening security, not proof of anything: another process of the
//! same user can forge them. Treat [`SessionEvent::Locked`], [`SessionEvent::Suspending`] and
//! [`SessionEvent::Ending`] as reasons to lock, and never unlock on [`SessionEvent::Unlocked`]
//! or [`SessionEvent::Resumed`] alone.
//!
//! ```
//! use chaveiro_session::{SessionEvent, SessionMonitor};
//!
//! let monitor = SessionMonitor::start(|event| match event {
//!     SessionEvent::Locked | SessionEvent::Suspending | SessionEvent::Ending => {
//!         println!("{event:?}: locking the keys");
//!     }
//!     SessionEvent::Unlocked | SessionEvent::Resumed => {}
//! });
//! match monitor {
//!     // Events arrive until the monitor is dropped.
//!     Ok(monitor) => drop(monitor),
//!     Err(error) => eprintln!("no session events here: {error}"),
//! }
//! ```

use std::fmt;
use std::io;

#[cfg(target_os = "linux")]
mod dbus;
mod delivery;
// Two attributes, because clippy only treats a bare `cfg(test)` as test code.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod fake_bus;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
// The mapping has no FFI, so its tests run on every host.
#[cfg(any(test, target_os = "macos"))]
mod macos_events;
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod test_support;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod unsupported;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as sys;
#[cfg(target_os = "macos")]
use macos as sys;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use unsupported as sys;
#[cfg(windows)]
use windows as sys;

/// A change in the state of the user's session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionEvent {
    /// The screen locked, or the desktop asked for it to be locked. On Windows a session
    /// that loses its display, by a Remote Desktop disconnect or by fast user switching to
    /// another user, is reported as locked too; on macOS, a session that loses the console
    /// to another user or to the login window.
    Locked,
    /// The screen unlocked. On Windows a session that reconnects to a display is reported
    /// as unlocked, even if it shows the lock screen first.
    Unlocked,
    /// The machine is about to sleep or hibernate.
    Suspending,
    /// The machine woke up.
    Resumed,
    /// The user is logging out or the machine is shutting down. The process may be killed
    /// soon after the callback returns.
    Ending,
}

/// Delivers [`SessionEvent`]s to a callback on a background thread until dropped.
///
/// The callback runs one call at a time, in the order the OS reported the events. When two
/// sources report the same transition (logind's `Lock` signal and its `LockedHint`, say), it
/// sees the event once: a lock or power event that repeats the current state is dropped, and
/// so is an [`SessionEvent::Ending`] right after another.
///
/// Dropping the monitor stops the thread and waits for it, including for a callback that is
/// running at the time. A callback may drop the monitor too; the thread then exits after
/// the callback returns.
pub struct SessionMonitor {
    /// Only held: its `Drop` stops and joins the monitor thread.
    _running: sys::Monitor,
}

impl SessionMonitor {
    /// Starts listening and returns once the OS has accepted every subscription, so no event
    /// after this call is missed.
    ///
    /// A callback that panics does not stop the monitor; the panic is reported by the panic
    /// hook and the next event is delivered as usual.
    ///
    /// # Errors
    ///
    /// - Windows: the hidden window or one of its notification registrations failed.
    /// - Linux: neither the system bus nor the session bus could be reached; the error lists
    ///   every address tried. One missing bus (a headless box has no session bus) is not an
    ///   error.
    /// - macOS: the power or dynamic store registration failed.
    /// - Elsewhere: [`io::ErrorKind::Unsupported`].
    pub fn start(on_event: impl Fn(SessionEvent) + Send + 'static) -> io::Result<SessionMonitor> {
        let delivery = delivery::Delivery::new(on_event);
        sys::Monitor::start(delivery).map(|running| SessionMonitor { _running: running })
    }
}

impl fmt::Debug for SessionMonitor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("SessionMonitor").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SessionMonitor>();
    }
}
