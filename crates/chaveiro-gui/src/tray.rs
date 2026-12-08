// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's tray icon: whether there is one, and what closing the window does then.
//!
//! The icon and its menu are Slint's `SystemTrayIcon`. Slint does not say whether the icon
//! reached a tray: on Linux it needs a StatusNotifierItem host on D-Bus, which GNOME has
//! only with an extension and WSLg not at all. So the window asks D-Bus first, off its
//! thread, and puts up an icon only where one can show; elsewhere closing the window
//! closes it, as without a tray.

/// Whether the window has a tray icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayPresence {
    /// Not asked for: a window started by hand, or `tray = false`.
    Off,
    /// Asked for; whether the desktop has a tray is not known yet.
    Probing,
    /// The icon is up.
    Shown,
    /// Asked for, and the desktop has no tray to show it in.
    Unavailable,
}

impl TrayPresence {
    /// What a window that asked for a tray (`requested`) starts with.
    #[must_use]
    pub const fn at_start(requested: bool) -> Self {
        if requested { Self::Probing } else { Self::Off }
    }

    /// What the probe found. A presence that is not waiting for it stays.
    #[must_use]
    pub const fn answered(self, host_available: bool) -> Self {
        match self {
            Self::Probing if host_available => Self::Shown,
            Self::Probing => Self::Unavailable,
            other => other,
        }
    }

    /// Whether closing the window hides it in the tray rather than closing it. Only with an
    /// icon to bring it back: a window hidden with none could come back only through
    /// `chaveiro gui`.
    #[must_use]
    pub const fn closing_hides(self) -> bool {
        matches!(self, Self::Shown)
    }

    /// Whether a window started hidden (`--hidden`) and never shown should end: it waited
    /// in a tray that is not there.
    #[must_use]
    pub const fn hidden_start_ends(self, never_shown: bool) -> bool {
        never_shown && matches!(self, Self::Unavailable)
    }
}

/// The D-Bus name a StatusNotifierItem host owns; Slint's tray registers with it.
pub const STATUS_NOTIFIER_WATCHER: &str = "org.kde.StatusNotifierWatcher";

/// Whether the desktop can show a tray icon. On Windows the shell's notification area is
/// always there; on Linux and the BSDs a StatusNotifierItem host must own its D-Bus name.
/// It may block on D-Bus for a moment: call it off the window's thread.
#[must_use]
pub fn tray_host_available() -> bool {
    #[cfg(windows)]
    {
        true
    }
    #[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
    {
        status_notifier_watcher_on(None)
    }
    #[cfg(not(any(windows, all(unix, not(target_vendor = "apple"), not(target_os = "android")))))]
    {
        false
    }
}

/// Whether a StatusNotifierItem host owns its name on the bus at `address`, or on the
/// session bus when `None`. A bus that cannot be reached has none.
#[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
#[must_use]
pub fn status_notifier_watcher_on(address: Option<&str>) -> bool {
    let connection = match address {
        Some(address) => zbus::blocking::connection::Builder::address(address)
            .and_then(zbus::blocking::connection::Builder::build),
        None => zbus::blocking::Connection::session(),
    };
    let Ok(connection) = connection else { return false };
    let Ok(bus) = zbus::blocking::fdo::DBusProxy::new(&connection) else { return false };
    let Ok(name) = zbus::names::BusName::try_from(STATUS_NOTIFIER_WATCHER) else { return false };
    bus.name_has_owner(name).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_hides_only_with_an_icon_up() {
        let cases = [
            (TrayPresence::Off, false),
            (TrayPresence::Probing, false),
            (TrayPresence::Shown, true),
            (TrayPresence::Unavailable, false),
        ];
        for (presence, hides) in cases {
            assert_eq!(
                presence.closing_hides(),
                hides,
                "({presence:?}): expected closing_hides {hides}"
            );
        }
    }

    #[test]
    fn the_probe_answer_settles_only_a_presence_waiting_for_it() {
        assert_eq!(TrayPresence::at_start(false), TrayPresence::Off);
        assert_eq!(TrayPresence::at_start(true), TrayPresence::Probing);
        assert_eq!(TrayPresence::Probing.answered(true), TrayPresence::Shown);
        assert_eq!(TrayPresence::Probing.answered(false), TrayPresence::Unavailable);
        assert_eq!(
            TrayPresence::Off.answered(true),
            TrayPresence::Off,
            "(window without a tray): expected no icon whatever the desktop has"
        );
    }

    #[test]
    fn a_hidden_start_without_a_tray_ends_unless_the_window_was_shown() {
        assert!(TrayPresence::Unavailable.hidden_start_ends(true));
        assert!(
            !TrayPresence::Unavailable.hidden_start_ends(false),
            "(shown since): expected the window kept, closing closes it"
        );
        assert!(!TrayPresence::Probing.hidden_start_ends(true), "(still probing)");
        assert!(!TrayPresence::Shown.hidden_start_ends(true));
    }

    #[cfg(windows)]
    #[test]
    fn windows_always_has_a_notification_area() {
        assert!(tray_host_available());
    }

    #[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
    #[test]
    fn a_bus_that_cannot_be_reached_has_no_tray_host() {
        let missing = std::env::temp_dir().join("chaveiro-gui-no-such-bus");
        let address = format!("unix:path={}", missing.display());
        assert!(
            !status_notifier_watcher_on(Some(&address)),
            "(bus {address}): expected no tray host | received: one"
        );
    }
}
