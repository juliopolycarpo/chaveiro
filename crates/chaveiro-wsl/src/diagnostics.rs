// SPDX-License-Identifier: GPL-3.0-or-later

//! What the listener and the relay say about themselves, on standard error.
//!
//! A systemd unit sends it to the journal, which adds the time. The relay inherits the
//! listener's standard error, so each line names the role that wrote it.

use std::fmt;
use std::io::Write;

use crate::arguments::Role;

/// How much a line matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Normal operation.
    Info,
    /// Something is off and the program carries on.
    Warning,
    /// Something the program cannot do.
    Error,
}

impl Level {
    const fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warn",
            Self::Error => "error",
        }
    }
}

/// Formats one line: level, role, message, with line breaks escaped so a record is one
/// line.
#[must_use]
pub fn format_line(role: Role, level: Level, message: fmt::Arguments<'_>) -> String {
    let message = message.to_string().replace('\r', "\\r").replace('\n', "\\n");
    format!("{:<5} {role}: {message}\n", level.label())
}

/// Writes one line to standard error. Nowhere to report a failure to; it is best effort.
pub fn log(level: Level, message: fmt::Arguments<'_>) {
    let line = format_line(Role::current(), level, message);
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// Logs normal operation.
pub fn info(message: fmt::Arguments<'_>) {
    log(Level::Info, message);
}

/// Logs something that is off while the program carries on.
pub fn warning(message: fmt::Arguments<'_>) {
    log(Level::Warning, message);
}

/// Logs something that cannot be done.
pub fn error(message: fmt::Arguments<'_>) {
    log(Level::Error, message);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_level_role_and_a_single_line_message() {
        let line = format_line(Role::Listener, Level::Warning, format_args!("relay {}:\ngone", 7));
        assert_eq!(line, "warn  listener: relay 7:\\ngone\n");
        assert_eq!(format_line(Role::Relay, Level::Info, format_args!("x")), "info  relay: x\n");
        assert_eq!(format_line(Role::Relay, Level::Error, format_args!("x")), "error relay: x\n");
    }

    #[test]
    fn logging_does_not_fail_whatever_the_level() {
        info(format_args!("test line from chaveiro-wsl"));
        warning(format_args!("test line from chaveiro-wsl"));
        error(format_args!("test line from chaveiro-wsl"));
    }
}
