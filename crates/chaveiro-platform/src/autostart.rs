// SPDX-License-Identifier: GPL-3.0-or-later

//! Starting the agent when the user logs in.
//!
//! - Linux: a systemd user unit, `~/.config/systemd/user/chaveiro-agent.service`, enabled
//!   and started with `systemctl --user`.
//! - Windows: the value `chaveiro-agent` under the per-user `Run` key, which needs no
//!   elevation. Enabling also starts the agent now, detached and without a window.
//! - Other systems: [`io::ErrorKind::Unsupported`].
//!
//! Disabling removes the registration only: an agent that is running keeps running.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(windows)]
mod run_key;
#[cfg(any(target_os = "linux", test))]
mod systemd;

/// Whether the agent starts at login, and which program does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartState {
    /// Nothing starts the agent at login.
    NotRegistered,
    /// `program` starts at login. It may differ from the agent the caller would register,
    /// for example after the binaries moved.
    Registered {
        /// The program the registration runs.
        program: PathBuf,
    },
}

impl fmt::Display for AutostartState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegistered => f.write_str("not registered"),
            Self::Registered { program } => write!(f, "registered for {}", program.display()),
        }
    }
}

/// Whether the agent starts at login.
///
/// # Errors
///
/// The system's error when the registration cannot be read, such as a missing
/// `systemctl`; [`io::ErrorKind::Unsupported`] on systems other than Linux and Windows.
pub fn status() -> io::Result<AutostartState> {
    #[cfg(target_os = "linux")]
    {
        systemd::SystemdUserUnit::for_current_user()?.status()
    }
    #[cfg(windows)]
    {
        run_key::RunKey::current_user().status()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(unsupported())
    }
}

/// Registers `program` to start at login, replacing any earlier registration, and starts
/// it now. A second agent that finds one already running exits by itself, so starting it
/// is safe when one runs.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a program path the registration cannot hold, the
/// system's error when it cannot be written or the agent cannot be started, and
/// [`io::ErrorKind::Unsupported`] on systems other than Linux and Windows.
pub fn enable(program: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        systemd::SystemdUserUnit::for_current_user()?.enable(program)
    }
    #[cfg(windows)]
    {
        run_key::RunKey::current_user().enable(program)?;
        run_key::start_detached(program)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = program;
        Err(unsupported())
    }
}

/// Stops starting the agent at login. A running agent keeps running. Returns false when
/// nothing was registered.
///
/// # Errors
///
/// The system's error when the registration cannot be removed, and
/// [`io::ErrorKind::Unsupported`] on systems other than Linux and Windows.
pub fn disable() -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        systemd::SystemdUserUnit::for_current_user()?.disable()
    }
    #[cfg(windows)]
    {
        run_key::RunKey::current_user().disable()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        Err(unsupported())
    }
}

#[cfg(any(not(any(target_os = "linux", windows)), test))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "(start at login): expected Linux with systemd or Windows | received: {}",
            std::env::consts::OS
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_says_what_is_registered() {
        assert_eq!(AutostartState::NotRegistered.to_string(), "not registered");
        let registered = AutostartState::Registered { program: PathBuf::from("agent") };
        assert_eq!(registered.to_string(), "registered for agent");
    }

    #[test]
    fn unsupported_names_the_system() {
        let error = unsupported();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error.to_string().ends_with(&format!("received: {}", std::env::consts::OS)),
            "(unsupported error): expected the system name at the end | received: {error}"
        );
    }

    /// The real registration of this machine is read, never changed.
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn status_reads_the_real_registration() {
        // A machine without a user manager, such as a container, has no state to read.
        let result = status();
        #[cfg(windows)]
        assert!(result.is_ok(), "(autostart status): expected a state | received: {result:?}");
        #[cfg(target_os = "linux")]
        drop(result);
    }
}
