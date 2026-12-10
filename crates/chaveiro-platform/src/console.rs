// SPDX-License-Identifier: GPL-3.0-or-later

//! Reaching the console of whoever started the program.
//!
//! A Windows program built for the GUI subsystem has no console, so what it prints goes
//! nowhere even when it was started from one. [`attach_parent_console`] gives such a
//! program the console of its parent for a command that has something to say, such as
//! `--help`, and leaves the daemon alone: a daemon holding a console would end with it.

#[cfg(windows)]
mod windows;

/// Makes standard output and standard error reach the console that started this process.
///
/// A stream the parent already redirected to a file or a pipe is left as it is, and so is
/// everything when there is no parent console, as at logon. Does nothing off Windows,
/// where a program always has the streams of its parent.
pub fn attach_parent_console() {
    #[cfg(windows)]
    windows::attach_parent_console();
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn attaching_twice_leaves_standard_error_writable() {
        attach_parent_console();
        attach_parent_console();
        writeln!(std::io::stderr(), "console attached twice")
            .expect("(standard error): expected it to stay writable after attaching");
    }
}
