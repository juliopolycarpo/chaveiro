// SPDX-License-Identifier: GPL-3.0-or-later

//! Starting child processes from a hardened daemon.
//!
//! On Windows, [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon) restricts
//! the token's default access list, and a child gets a copy of that token. A child, and the
//! anonymous pipes `std` creates for its stdio, need the user's normal access instead, so
//! the daemon starts every child through [`spawn_with_default_access`].

use std::io;
use std::process::{Child, Command};

/// Spawns `command` with the user's normal default access list.
///
/// On Windows, after [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon),
/// this opens a window for the duration of one spawn: the normal default list goes back,
/// `command.spawn()` runs, and the restricted list returns even if the spawn fails or
/// panics. During the window every new kernel object of the process takes the user's
/// normal access; a sweep afterwards restricts the threads created in it. The child and
/// its stdio pipes keep normal access by design. Concurrent calls wait for each other, so
/// they share one window at a time.
///
/// Without that hardening, and on other systems, it is `command.spawn()`.
///
/// # Errors
///
/// The error of `command.spawn()`, or the error that kept the restricted list from coming
/// back; in that case the child, if it started, is killed.
pub fn spawn_with_default_access(command: &mut Command) -> io::Result<Child> {
    crate::memory::spawn_in_open_window(command, || {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhardened_process_spawns_as_usual() {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.arg("--list").stdout(std::process::Stdio::null());
        let status = spawn_with_default_access(&mut command).unwrap().wait().unwrap();
        assert!(status.success(), "(test binary --list): expected success | received: {status}");

        let error =
            spawn_with_default_access(&mut Command::new("chaveiro-no-such-program")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }
}
