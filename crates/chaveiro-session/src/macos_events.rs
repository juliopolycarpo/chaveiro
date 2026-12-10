// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the macOS sources mean, kept apart from the FFI so the tests run on every host.
//!
//! Three sources feed the macOS monitor:
//!
//! - The distributed notifications `com.apple.screenIsLocked` and `com.apple.screenIsUnlocked`.
//!   Apple does not document them; loginwindow has posted them for many releases and
//!   screen savers and password managers rely on them, but a release could drop them. That
//!   is why sleep comes from the documented power API below too: a Mac that locks on sleep
//!   still relocks if the lock notification ever goes away.
//! - IOKit system power messages (`IORegisterForSystemPower`), the documented C API for
//!   sleep and wake.
//! - The console user in the SystemConfiguration dynamic store. Fast user switching hands
//!   the console to another user or to the login window; the dynamic store reports that
//!   through a documented key without the Objective-C runtime that the equivalent
//!   `NSWorkspaceSessionDidResignActiveNotification` would need.

use crate::SessionEvent;

/// The distributed notification loginwindow posts when the screen locks.
pub(crate) const SCREEN_IS_LOCKED: &str = "com.apple.screenIsLocked";
/// The distributed notification loginwindow posts when the screen unlocks.
pub(crate) const SCREEN_IS_UNLOCKED: &str = "com.apple.screenIsUnlocked";

/// `kIOMessageCanSystemSleep`: idle sleep asks first, and may be vetoed.
pub(crate) const IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xE000_0270;
/// `kIOMessageSystemWillSleep`: sleep is decided; it waits for the acknowledgement.
pub(crate) const IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xE000_0280;
/// `kIOMessageSystemWillNotSleep`: a vetoed idle sleep. Ignored, so only tests name it.
#[cfg(test)]
const IO_MESSAGE_SYSTEM_WILL_NOT_SLEEP: u32 = 0xE000_0290;
/// `kIOMessageSystemHasPoweredOn`: the wake has finished.
pub(crate) const IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xE000_0300;
/// `kIOMessageSystemWillPowerOn`: the wake has started; nothing is reported until it ends.
#[cfg(test)]
const IO_MESSAGE_SYSTEM_WILL_POWER_ON: u32 = 0xE000_0320;

/// The console user `SCDynamicStoreCopyConsoleUser` names at the login window.
const LOGIN_WINDOW_USER: &str = "loginwindow";

/// The distributed notification names the monitor observes. Tests swap in private names,
/// so they exercise the whole path without telling the rest of the session it locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScreenNotifications {
    pub(crate) locked: String,
    pub(crate) unlocked: String,
}

impl ScreenNotifications {
    /// The names loginwindow posts.
    pub(crate) fn system() -> ScreenNotifications {
        ScreenNotifications {
            locked: SCREEN_IS_LOCKED.to_owned(),
            unlocked: SCREEN_IS_UNLOCKED.to_owned(),
        }
    }

    /// The event a notification called `name` reports, if any.
    pub(crate) fn event_for(&self, name: &str) -> Option<SessionEvent> {
        if name == self.locked {
            Some(SessionEvent::Locked)
        } else if name == self.unlocked {
            Some(SessionEvent::Unlocked)
        } else {
            None
        }
    }
}

/// Acknowledges a power message, as `IOAllowPowerChange` does. The system waits up to 30
/// seconds for it before sleeping anyway, so every message that asks must get one.
pub(crate) trait PowerChangeAcknowledger {
    fn allow_power_change(&self, notification_id: isize);
}

/// Reports what a system power message means and acknowledges it when the system waits for
/// that. The event goes out before the acknowledgement: once acknowledged, the machine may
/// sleep before anything else runs.
///
/// A sleep is never vetoed (`IOCancelPowerChange`); the monitor only watches.
pub(crate) fn handle_power_message(
    message_type: u32,
    notification_id: isize,
    deliver: impl FnOnce(SessionEvent),
    acknowledger: &impl PowerChangeAcknowledger,
) {
    match message_type {
        IO_MESSAGE_CAN_SYSTEM_SLEEP => acknowledger.allow_power_change(notification_id),
        IO_MESSAGE_SYSTEM_WILL_SLEEP => {
            deliver(SessionEvent::Suspending);
            acknowledger.allow_power_change(notification_id);
        }
        IO_MESSAGE_SYSTEM_HAS_POWERED_ON => deliver(SessionEvent::Resumed),
        _ => {}
    }
}

/// Who holds the console, as the dynamic store reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleUser {
    /// Nobody is logged in at the console: the login window shows.
    Nobody,
    /// The user with this ID.
    User(u32),
}

impl ConsoleUser {
    /// Reads `SCDynamicStoreCopyConsoleUser`'s answer: no name, or `loginwindow`, means the
    /// login window holds the console.
    pub(crate) fn from_store(name: Option<&str>, user_id: u32) -> ConsoleUser {
        match name {
            None | Some(LOGIN_WINDOW_USER) => ConsoleUser::Nobody,
            Some(_) => ConsoleUser::User(user_id),
        }
    }

    /// The event a console change reports to a process of `own_user_id`. Losing the console,
    /// to another user or to the login window, leaves nobody at this session, as a Windows
    /// console disconnect does, so it counts as locked. Getting it back counts as unlocked,
    /// which re-arms the delivery filter for the next lock; consumers never unlock on it.
    pub(crate) fn event_for(self, own_user_id: u32) -> SessionEvent {
        match self {
            ConsoleUser::User(user_id) if user_id == own_user_id => SessionEvent::Unlocked,
            ConsoleUser::User(_) | ConsoleUser::Nobody => SessionEvent::Locked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionEvent::{Locked, Resumed, Unlocked};
    use std::cell::RefCell;

    /// Stands in for IOKit's root power domain: records each `IOAllowPowerChange`, and the
    /// order of events and acknowledgements.
    #[derive(Default)]
    struct FakePowerManagement {
        log: RefCell<Vec<String>>,
    }

    impl PowerChangeAcknowledger for FakePowerManagement {
        fn allow_power_change(&self, notification_id: isize) {
            self.log.borrow_mut().push(format!("allow {notification_id}"));
        }
    }

    impl FakePowerManagement {
        fn send(&self, message_type: u32, notification_id: isize) -> Vec<String> {
            handle_power_message(
                message_type,
                notification_id,
                |event| self.log.borrow_mut().push(format!("{event:?}")),
                self,
            );
            self.log.take()
        }
    }

    #[test]
    fn system_names_are_the_loginwindow_notifications() {
        let names = ScreenNotifications::system();
        assert_eq!(names.event_for("com.apple.screenIsLocked"), Some(Locked));
        assert_eq!(names.event_for("com.apple.screenIsUnlocked"), Some(Unlocked));
    }

    #[test]
    fn other_notification_names_report_nothing() {
        let names = ScreenNotifications::system();
        for name in ["", "com.apple.screensaver.didstart", "com.apple.screenIsLocked.extra"] {
            assert_eq!(
                names.event_for(name),
                None,
                "(notification): expected no event for {name:?}"
            );
        }
    }

    #[test]
    fn private_names_replace_the_system_ones() {
        let names =
            ScreenNotifications { locked: "test.lock".into(), unlocked: "test.unlock".into() };
        assert_eq!(names.event_for("test.lock"), Some(Locked));
        assert_eq!(names.event_for(SCREEN_IS_LOCKED), None);
    }

    #[test]
    fn will_sleep_reports_suspending_before_allowing_the_sleep() {
        let power = FakePowerManagement::default();
        assert_eq!(power.send(IO_MESSAGE_SYSTEM_WILL_SLEEP, 7), ["Suspending", "allow 7"]);
    }

    #[test]
    fn can_sleep_is_allowed_without_an_event() {
        let power = FakePowerManagement::default();
        assert_eq!(power.send(IO_MESSAGE_CAN_SYSTEM_SLEEP, 3), ["allow 3"]);
    }

    #[test]
    fn has_powered_on_reports_resumed_without_an_acknowledgement() {
        let power = FakePowerManagement::default();
        assert_eq!(power.send(IO_MESSAGE_SYSTEM_HAS_POWERED_ON, 9), [format!("{Resumed:?}")]);
    }

    #[test]
    fn other_power_messages_are_ignored() {
        let power = FakePowerManagement::default();
        for message in [IO_MESSAGE_SYSTEM_WILL_NOT_SLEEP, IO_MESSAGE_SYSTEM_WILL_POWER_ON, 0] {
            let log = power.send(message, 1);
            assert!(
                log.is_empty(),
                "(power message {message:#x}): expected nothing | received: {log:?}"
            );
        }
    }

    #[test]
    fn console_user_reads_the_login_window_as_nobody() {
        assert_eq!(ConsoleUser::from_store(None, 0), ConsoleUser::Nobody);
        assert_eq!(ConsoleUser::from_store(Some("loginwindow"), 0), ConsoleUser::Nobody);
        assert_eq!(ConsoleUser::from_store(Some("alice"), 501), ConsoleUser::User(501));
    }

    #[test]
    fn losing_the_console_locks_and_getting_it_back_unlocks() {
        let cases = [
            (ConsoleUser::User(501), Unlocked),
            (ConsoleUser::User(502), Locked),
            (ConsoleUser::Nobody, Locked),
        ];
        for (console, expected) in cases {
            assert_eq!(
                console.event_for(501),
                expected,
                "(console user for uid 501): expected {expected:?} | received console {console:?}"
            );
        }
    }
}
