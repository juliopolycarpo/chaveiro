// SPDX-License-Identifier: GPL-3.0-or-later

//! The system's own log, for what a program of the user must not be able to take back.
//!
//! A file in the user's directories can be rewritten by any program that runs as the user.
//! The journal of systemd and the Application event log of Windows accept entries from
//! anyone, and only an administrator can remove or change them. The agent sends each audit
//! entry here, so that the audit file can be compared with a copy out of reach.
//!
//! [`open`] gives the log of this system, or `None` where there is none to use: a Linux
//! without systemd's journal (a WSL distribution, a container), and macOS, where no
//! entry that the user cannot read back or remove is cheap to write.

use std::io;

#[cfg(windows)]
mod event_log;
#[cfg(target_os = "linux")]
mod journal;

/// How much attention an entry asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Something that happened as the user wanted.
    Info,
    /// Something that was refused or went wrong.
    Warning,
}

/// One entry for the system log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemLogEntry<'a> {
    /// How much attention it asks for.
    pub severity: Severity,
    /// A line for a person: what the journal shows by default.
    pub message: &'a str,
    /// Named values that go with it, to be searched and compared. Names are capital
    /// letters, digits and `_`, and do not start with `_`: the form the journal accepts.
    pub fields: &'a [(&'a str, &'a str)],
}

/// Where audit entries are mirrored. The agent calls it on the thread that serves a request,
/// so an implementation must not wait on anything for long.
pub trait SystemLog: Send + Sync {
    /// Writes `entry` to the system log.
    ///
    /// # Errors
    ///
    /// The system log did not take the entry.
    fn write(&self, entry: &SystemLogEntry<'_>) -> io::Result<()>;
}

/// The system log of this system, as `source` names it: the program that wrote the entry.
/// `None` when this system has none to write to.
///
/// # Errors
///
/// The system has a log and refused the registration of `source`.
pub fn open(source: &str) -> io::Result<Option<Box<dyn SystemLog>>> {
    #[cfg(target_os = "linux")]
    {
        Ok(journal::JournalLog::connect(source).map(|log| Box::new(log) as Box<dyn SystemLog>))
    }
    #[cfg(windows)]
    {
        event_log::EventLog::register(source).map(|log| Some(Box::new(log) as Box<dyn SystemLog>))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = source;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_system_without_a_log_is_not_an_error() {
        // Whether there is a journal or an event log here or not, asking for it must not fail.
        let opened = open("chaveiro-test");
        assert!(
            opened.is_ok(),
            "(open the system log): expected Ok | received: {:?}",
            opened.err()
        );
    }
}
