// SPDX-License-Identifier: GPL-3.0-or-later

//! Starting child processes from a hardened daemon.
//!
//! On Windows, [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon) restricts
//! the token's default access list. Kernel objects the daemon creates without naming an
//! access list take that list, and so does a child process the daemon starts, together
//! with its first thread. That is what [`spawn_restricted`] relies on. What a child needs
//! at normal access, such as the pipes of its standard streams, is made inside
//! [`with_default_access`].

use std::io;
use std::process::{Child, Command};

/// Runs `work` with the user's normal default access list, and returns its result.
///
/// On Windows, after [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon),
/// this opens a window for the duration of `work`: the normal default list goes back,
/// `work` runs, and the restricted list returns even if `work` panics. During the window
/// every new kernel object of the process takes the user's normal access; a sweep
/// afterwards restricts the threads created in it. Concurrent calls, and
/// [`spawn_restricted`], wait for each other, so they share one window at a time. Keep
/// `work` short: other threads that create objects meanwhile get the normal access too.
///
/// Without that hardening, and on other systems, it just runs `work`.
///
/// # Errors
///
/// The error that kept the restricted list from coming back. `work` has run by then, and
/// its result is dropped.
pub fn with_default_access<T>(work: impl FnOnce() -> T) -> io::Result<T> {
    crate::memory::with_open_window(work)
}

/// Spawns `command` so that the child's process and its first thread are born restricted:
/// the user's other programs can query, wait for and end the child, and nothing more, from
/// the first instant. The handle `command.spawn()` returns keeps full access.
///
/// On Windows, after [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon),
/// the kernel takes both lists from the daemon's token, which is what the hardening
/// restricted. The child's own token starts with a copy of that list too, so the pipes and
/// children it makes would be refused to the user: use this for a program that starts
/// none of its own, and that hardens itself as
/// [`HardeningScope::Leaf`](crate::memory::HardeningScope::Leaf).
///
/// Do not use [`Stdio::piped`](std::process::Stdio::piped) with it: `std` would make those
/// pipes under the restricted list, and the child could not open its end. Make them in
/// [`with_default_access`] and pass them as `Stdio::from`.
///
/// Without that hardening, and on other systems, it is `command.spawn()`.
///
/// # Errors
///
/// The error of `command.spawn()`.
pub fn spawn_restricted(command: &mut Command) -> io::Result<Child> {
    crate::memory::spawn_restricted(command)
}

/// [`with_default_access`] for `prepare`, then [`spawn_restricted`] for the command it
/// returns, as one step: for a restricted child that needs pipes. `prepare` makes the
/// pipes, gives the child its ends through the command, and returns ours beside it.
///
/// Prefer it to the two calls in a row. Closing the window of [`with_default_access`]
/// ends with a sweep over every thread of the system that takes tens of milliseconds;
/// here that runs after the child was started, so the child does not wait for it.
///
/// # Errors
///
/// The error of `prepare`, of the spawn, or the one that kept the restricted list from
/// coming back; in that last case the child, if it started, is killed.
pub fn spawn_restricted_after<P>(
    prepare: impl FnOnce() -> io::Result<(Command, P)>,
) -> io::Result<(Child, P)> {
    crate::memory::spawn_restricted_after(prepare)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhardened_process_spawns_as_usual() {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.arg("--list").stdout(std::process::Stdio::null());
        let status = spawn_restricted(&mut command).unwrap().wait().unwrap();
        assert!(status.success(), "(test binary --list): expected success | received: {status}");

        let error = spawn_restricted(&mut Command::new("chaveiro-no-such-program")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[test]
    fn unhardened_process_prepares_then_spawns() {
        let (mut child, kept) = spawn_restricted_after(|| {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command.arg("--list").stdout(std::process::Stdio::null());
            Ok((command, "kept"))
        })
        .unwrap();
        assert_eq!(kept, "kept");
        assert!(child.wait().unwrap().success());

        // What `prepare` refuses is the error, and nothing is spawned.
        let refused = spawn_restricted_after(|| {
            Err::<(Command, ()), _>(io::Error::other("(prepare): refused"))
        })
        .unwrap_err();
        assert_eq!(refused.to_string(), "(prepare): refused");
    }

    #[test]
    fn unhardened_process_runs_work_as_usual() {
        assert_eq!(with_default_access(|| 6 * 7).unwrap(), 42);
    }
}
