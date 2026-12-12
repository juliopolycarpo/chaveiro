// SPDX-License-Identifier: GPL-3.0-or-later

//! Finding the user's display from a process that started without one.
//!
//! A daemon the service manager starts at login is older than the graphical session, so
//! its environment names no display and a dialog it starts has nowhere to open. On Linux
//! [`display_environment`] looks for the session where it announces itself:
//!
//! 1. the environment of the systemd user manager, into which desktops import `DISPLAY`,
//!    `WAYLAND_DISPLAY` and `XAUTHORITY` when the session starts;
//! 2. the Wayland socket in the user's runtime directory and the X11 socket in
//!    `/tmp/.X11-unix`, for sessions that import nothing, such as WSLg.
//!
//! Windows and macOS have one window system per session and need none of this.

// The search is compiled wherever its tests can run, so the parsing is checked on every
// system; only Linux and the other free Unix systems use it outside tests.
#![cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]

/// The variables taken from the session: where a window opens, and how it should look
/// there. Nothing else of the session's environment is passed on.
const SESSION_VARIABLES: [&str; 7] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "XCURSOR_THEME",
    "XCURSOR_SIZE",
];

/// The variables of which one has to be set for a window to open.
const DISPLAY_VARIABLES: [&str; 2] = ["WAYLAND_DISPLAY", "DISPLAY"];

/// How a child of this process gets to the user's display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayEnvironment {
    /// This process can open a window itself, so a child inherits what it needs.
    Inherited,
    /// This process names no display, and the session was found: a child needs these
    /// variables set.
    Found(Vec<(String, String)>),
    /// No display: nobody is logged in to a graphical session.
    Absent,
}

impl DisplayEnvironment {
    /// True when a child can open a window.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        !matches!(self, Self::Absent)
    }

    /// The variables to set for a child, beyond the environment it inherits.
    #[must_use]
    pub fn variables(&self) -> &[(String, String)] {
        match self {
            Self::Found(variables) => variables,
            Self::Inherited | Self::Absent => &[],
        }
    }
}

/// How a child of this process gets to the user's display, right now. The answer changes
/// when the user logs in or out, so it is asked again for each dialog.
#[must_use]
pub fn display_environment() -> DisplayEnvironment {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        unix::display_environment()
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        DisplayEnvironment::Inherited
    }
}

/// The session variables in `text`, the output of `systemctl --user show-environment`:
/// one `NAME=value` per line. Empty unless a display is among them.
///
/// A value with a character the shell would treat specially is printed in `$'...'` form;
/// no display name or path of a real session needs that, so such a value is left out
/// instead of being unescaped.
fn session_variables_in(text: &str) -> Vec<(String, String)> {
    let variables: Vec<(String, String)> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(name, value)| {
            SESSION_VARIABLES.contains(name) && !value.is_empty() && !value.starts_with("$'")
        })
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    let names_a_display =
        variables.iter().any(|(name, _)| DISPLAY_VARIABLES.contains(&name.as_str()));
    if names_a_display { variables } else { Vec::new() }
}

#[cfg(unix)]
mod unix {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use super::{DISPLAY_VARIABLES, DisplayEnvironment, session_variables_in};

    /// Where X servers put their sockets.
    const X11_SOCKET_DIRECTORY: &str = "/tmp/.X11-unix";

    pub(super) fn display_environment() -> DisplayEnvironment {
        let user_id = crate::ipc::effective_user_id();
        let runtime_directory = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{user_id}")));
        find_display(&DisplaySources {
            own_variable: &|name| std::env::var_os(name),
            user_manager_environment: &user_manager_environment,
            runtime_directory: &runtime_directory,
            x11_socket_directory: Path::new(X11_SOCKET_DIRECTORY),
            user_id,
        })
    }

    /// Where [`find_display`] looks.
    pub(super) struct DisplaySources<'a> {
        /// A variable of this process.
        pub(super) own_variable: &'a dyn Fn(&str) -> Option<OsString>,
        /// What `systemctl --user show-environment` prints, or `None` without a user
        /// manager. Only called when this process names no display.
        pub(super) user_manager_environment: &'a dyn Fn() -> Option<String>,
        /// The user's `XDG_RUNTIME_DIR`.
        pub(super) runtime_directory: &'a Path,
        /// `/tmp/.X11-unix`.
        pub(super) x11_socket_directory: &'a Path,
        /// The user this process runs as.
        pub(super) user_id: u32,
    }

    pub(super) fn find_display(sources: &DisplaySources<'_>) -> DisplayEnvironment {
        let own_display = DISPLAY_VARIABLES
            .iter()
            .any(|name| (sources.own_variable)(name).is_some_and(|value| !value.is_empty()));
        if own_display {
            return DisplayEnvironment::Inherited;
        }
        let imported = (sources.user_manager_environment)()
            .map(|text| session_variables_in(&text))
            .unwrap_or_default();
        if !imported.is_empty() {
            return DisplayEnvironment::Found(imported);
        }

        let mut variables = Vec::new();
        // A compositor's socket belongs to the user. An X server's may belong to root,
        // which starts it on some systems.
        let wayland =
            lowest_numbered_socket(sources.runtime_directory, "wayland-", &[sources.user_id]);
        if let Some(number) = wayland {
            variables.push(("WAYLAND_DISPLAY".to_owned(), format!("wayland-{number}")));
        }
        let x11 = lowest_numbered_socket(sources.x11_socket_directory, "X", &[sources.user_id, 0]);
        if let Some(number) = x11 {
            variables.push(("DISPLAY".to_owned(), format!(":{number}")));
        }
        if variables.is_empty() {
            DisplayEnvironment::Absent
        } else {
            DisplayEnvironment::Found(variables)
        }
    }

    /// The lowest `N` for which `directory` holds a socket named `<prefix>N` that belongs
    /// to one of `owners`. A link to a socket counts as the socket.
    fn lowest_numbered_socket(directory: &Path, prefix: &str, owners: &[u32]) -> Option<u32> {
        fs::read_dir(directory)
            .ok()?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name();
                let digits = name.to_str()?.strip_prefix(prefix)?;
                // `parse` alone would take "+1"; a lock file ends in ".lock".
                if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                let number: u32 = digits.parse().ok()?;
                let metadata = fs::metadata(entry.path()).ok()?;
                (metadata.file_type().is_socket() && owners.contains(&metadata.uid()))
                    .then_some(number)
            })
            .min()
    }

    /// The environment of the systemd user manager, or `None` when there is none to ask.
    fn user_manager_environment() -> Option<String> {
        let output = Command::new("systemctl")
            .args(["--user", "show-environment"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
    }

    #[cfg(test)]
    mod tests {
        use std::os::unix::net::UnixListener;

        use super::*;

        /// A private directory for sockets, removed on drop.
        struct SocketDirectory(PathBuf);

        impl SocketDirectory {
            fn new(label: &str) -> Self {
                let directory = crate::paths::Paths::sandbox_base_directory()
                    .join(format!("chaveiro-display-{label}-{}", std::process::id()));
                let _ = fs::remove_dir_all(&directory);
                fs::create_dir_all(&directory).unwrap();
                Self(directory)
            }

            /// Leaves a socket named `name` behind; the listener itself is not needed.
            fn socket(&self, name: &str) {
                drop(UnixListener::bind(self.0.join(name)).unwrap());
            }

            fn file(&self, name: &str) {
                fs::write(self.0.join(name), b"").unwrap();
            }
        }

        impl Drop for SocketDirectory {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn own_user_id() -> u32 {
            crate::ipc::effective_user_id()
        }

        /// Sources of a process without a display, a user manager that imported nothing
        /// and the two given directories.
        fn find_in(runtime: &Path, x11: &Path, user_id: u32) -> DisplayEnvironment {
            find_display(&DisplaySources {
                own_variable: &|_| None,
                user_manager_environment: &|| Some("XDG_RUNTIME_DIR=/run/user/1000\n".to_owned()),
                runtime_directory: runtime,
                x11_socket_directory: x11,
                user_id,
            })
        }

        #[test]
        fn a_process_that_names_a_display_asks_nobody() {
            let nowhere = Path::new("/nonexistent/chaveiro-display");
            let found = find_display(&DisplaySources {
                own_variable: &|name| (name == "DISPLAY").then(|| OsString::from(":7")),
                user_manager_environment: &|| {
                    panic!("(user manager): expected not to be asked | received: a question")
                },
                runtime_directory: nowhere,
                x11_socket_directory: nowhere,
                user_id: own_user_id(),
            });
            assert_eq!(found, DisplayEnvironment::Inherited);
        }

        #[test]
        fn an_empty_display_variable_is_no_display() {
            let nowhere = Path::new("/nonexistent/chaveiro-display");
            let found = find_display(&DisplaySources {
                own_variable: &|_| Some(OsString::new()),
                user_manager_environment: &|| None,
                runtime_directory: nowhere,
                x11_socket_directory: nowhere,
                user_id: own_user_id(),
            });
            assert_eq!(found, DisplayEnvironment::Absent);
        }

        #[test]
        fn what_the_session_imported_wins_over_the_sockets() {
            let runtime = SocketDirectory::new("imported");
            runtime.socket("wayland-0");
            let found = find_display(&DisplaySources {
                own_variable: &|_| None,
                user_manager_environment: &|| {
                    Some("DISPLAY=:1\nXAUTHORITY=/run/user/1000/gdm/Xauthority\n".to_owned())
                },
                runtime_directory: &runtime.0,
                x11_socket_directory: &runtime.0,
                user_id: own_user_id(),
            });
            assert_eq!(
                found.variables(),
                [
                    ("DISPLAY".to_owned(), ":1".to_owned()),
                    ("XAUTHORITY".to_owned(), "/run/user/1000/gdm/Xauthority".to_owned()),
                ]
            );
        }

        #[test]
        fn sockets_stand_in_for_a_session_that_imported_nothing() {
            let runtime = SocketDirectory::new("runtime");
            runtime.socket("wayland-1");
            runtime.file("wayland-0");
            runtime.file("wayland-1.lock");
            runtime.socket("bus");
            let x11 = SocketDirectory::new("x11");
            x11.socket("X3");
            x11.socket("X12");
            x11.socket("X+1");

            let found = find_in(&runtime.0, &x11.0, own_user_id());

            assert_eq!(
                found,
                DisplayEnvironment::Found(vec![
                    ("WAYLAND_DISPLAY".to_owned(), "wayland-1".to_owned()),
                    ("DISPLAY".to_owned(), ":3".to_owned()),
                ])
            );
        }

        #[test]
        fn a_socket_of_another_user_is_not_this_users_display() {
            let runtime = SocketDirectory::new("foreign");
            runtime.socket("wayland-0");
            runtime.socket("X0");
            // Any id that is neither this user's nor root's.
            let someone_else = own_user_id().max(1) + 1;

            let found = find_in(&runtime.0, &runtime.0, someone_else);

            assert_eq!(found, DisplayEnvironment::Absent);
        }

        #[test]
        fn no_session_anywhere_is_absent() {
            let empty = SocketDirectory::new("empty");
            let nowhere = Path::new("/nonexistent/chaveiro-display");
            assert_eq!(find_in(&empty.0, nowhere, own_user_id()), DisplayEnvironment::Absent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_session_variables_are_taken_from_the_user_manager() {
        let text = "HOME=/home/ana\nDISPLAY=:0\nLD_PRELOAD=/tmp/evil.so\nWAYLAND_DISPLAY=wayland-0\n\
                    XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth.ABC123\nXCURSOR_SIZE=24\nPATH=/usr/bin\n";
        let names: Vec<String> =
            session_variables_in(text).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XCURSOR_SIZE"]);
    }

    #[test]
    fn a_user_manager_without_a_display_gives_nothing() {
        let text =
            "XDG_RUNTIME_DIR=/run/user/1000\nXCURSOR_SIZE=24\nXDG_SESSION_TYPE=tty\nDISPLAY=\n";
        assert_eq!(session_variables_in(text), []);
    }

    #[test]
    fn an_escaped_value_is_left_out() {
        let text = "DISPLAY=$'odd\\nname'\nWAYLAND_DISPLAY=wayland-0\n";
        assert_eq!(
            session_variables_in(text),
            [("WAYLAND_DISPLAY".to_owned(), "wayland-0".to_owned())]
        );
    }

    #[test]
    fn only_a_found_display_adds_variables() {
        let found = DisplayEnvironment::Found(vec![("DISPLAY".to_owned(), ":0".to_owned())]);
        assert!(found.is_present());
        assert_eq!(found.variables().len(), 1);
        assert!(DisplayEnvironment::Inherited.is_present());
        assert!(DisplayEnvironment::Inherited.variables().is_empty());
        assert!(!DisplayEnvironment::Absent.is_present());
        assert!(DisplayEnvironment::Absent.variables().is_empty());
    }

    /// Whatever this machine has, asking never fails.
    #[test]
    fn asking_the_real_system_gives_an_answer() {
        let answer = display_environment();
        if cfg!(any(windows, target_os = "macos")) {
            assert_eq!(answer, DisplayEnvironment::Inherited);
        }
    }
}
