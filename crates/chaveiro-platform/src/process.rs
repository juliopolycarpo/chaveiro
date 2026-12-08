// SPDX-License-Identifier: GPL-3.0-or-later

//! Starting child processes from a hardened daemon.
//!
//! On Windows, [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon) restricts
//! the token's default access list. [`spawn_restricted`] starts a child whose process
//! object and first thread are born with that restricted list, while the child itself
//! starts with the user's normal default list, as any program of the user's does, and
//! restricts that from its own `main`
//! ([`HardeningScope::Leaf`](crate::memory::HardeningScope::Leaf)). What a child needs at
//! normal access, such as the pipes of its standard streams, is made inside
//! [`with_default_access`] or in the `prepare` step of [`spawn_restricted_after`].
//!
//! A child is described by a [`ChildRequest`] and not a [`std::process::Command`]: on
//! Windows the child is created with `CreateProcessW`, which `Command` cannot make with
//! the security attributes this needs.

use std::ffi::{OsStr, OsString};
use std::io::{self, PipeReader, PipeWriter};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};

#[cfg(windows)]
pub(crate) mod windows;

#[cfg(unix)]
type OwnedStdio = std::os::fd::OwnedFd;
#[cfg(windows)]
type OwnedStdio = std::os::windows::io::OwnedHandle;

/// Where one of a child's standard streams goes.
pub struct ChildStdio(StdioSource);

enum StdioSource {
    Null,
    Inherit,
    /// An end of a pipe or another handle the child gets as its own.
    Owned(OwnedStdio),
}

impl ChildStdio {
    /// The null device: reads end at once and writes are discarded.
    #[must_use]
    pub const fn null() -> Self {
        Self(StdioSource::Null)
    }

    /// The same stream as this process has.
    #[must_use]
    pub const fn inherit() -> Self {
        Self(StdioSource::Inherit)
    }

    /// For [`std::process::Command`], which the paths without a restricted spawn use.
    fn into_stdio(self) -> Stdio {
        match self.0 {
            StdioSource::Null => Stdio::null(),
            StdioSource::Inherit => Stdio::inherit(),
            StdioSource::Owned(owned) => Stdio::from(owned),
        }
    }
}

impl From<PipeReader> for ChildStdio {
    fn from(pipe: PipeReader) -> Self {
        Self(StdioSource::Owned(pipe.into()))
    }
}

impl From<PipeWriter> for ChildStdio {
    fn from(pipe: PipeWriter) -> Self {
        Self(StdioSource::Owned(pipe.into()))
    }
}

/// A child process this one started: what [`std::process::Child`] offers to identify,
/// poll, wait for and end it. It has no pipes of its own; those are the ends the caller
/// made.
///
/// It is its own type because `std` cannot make a `Child` from the handles `CreateProcessW`
/// returns. Dropping it neither waits for the child nor ends it.
#[derive(Debug)]
pub struct ChildProcess(ChildKind);

#[derive(Debug)]
enum ChildKind {
    Standard(Child),
    #[cfg(windows)]
    Created(windows::CreatedChild),
}

impl ChildProcess {
    /// The process id.
    #[must_use]
    pub fn id(&self) -> u32 {
        match &self.0 {
            ChildKind::Standard(child) => child.id(),
            #[cfg(windows)]
            ChildKind::Created(child) => child.id(),
        }
    }

    /// Ends the child. Succeeds if it had ended already.
    ///
    /// # Errors
    ///
    /// The error of the system call, when the child is still running.
    pub fn kill(&mut self) -> io::Result<()> {
        match &mut self.0 {
            ChildKind::Standard(child) => child.kill(),
            #[cfg(windows)]
            ChildKind::Created(child) => child.kill(),
        }
    }

    /// Waits for the child to end.
    ///
    /// # Errors
    ///
    /// The error of the system call.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match &mut self.0 {
            ChildKind::Standard(child) => child.wait(),
            #[cfg(windows)]
            ChildKind::Created(child) => child.wait(),
        }
    }

    /// The exit status if the child ended, without waiting.
    ///
    /// # Errors
    ///
    /// The error of the system call.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match &mut self.0 {
            ChildKind::Standard(child) => child.try_wait(),
            #[cfg(windows)]
            ChildKind::Created(child) => child.try_wait(),
        }
    }
}

impl From<Child> for ChildProcess {
    fn from(child: Child) -> Self {
        Self(ChildKind::Standard(child))
    }
}

/// A child process to start: program, arguments, environment and standard streams.
///
/// The child gets this process's environment plus the variables set here, and no console
/// window on Windows. Its streams are the null device unless set. Nothing else this
/// process holds open reaches it: on Windows only the three standard handles are
/// inherited, on Unix `std` marks every descriptor close-on-exec.
pub struct ChildRequest {
    program: PathBuf,
    arguments: Vec<OsString>,
    environment: Vec<(OsString, OsString)>,
    stdin: ChildStdio,
    stdout: ChildStdio,
    stderr: ChildStdio,
}

impl ChildRequest {
    /// A child that runs `program`. On Windows with a restricted spawn, `program` is the
    /// file to run, with its extension and its directory: no search path is used.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            arguments: Vec::new(),
            environment: Vec::new(),
            stdin: ChildStdio::null(),
            stdout: ChildStdio::null(),
            stderr: ChildStdio::null(),
        }
    }

    /// Appends `arguments`.
    #[must_use]
    pub fn args<I, S>(mut self, arguments: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.arguments.extend(arguments.into_iter().map(|argument| argument.as_ref().to_owned()));
        self
    }

    /// Sets environment variables for the child, replacing a variable of the same name
    /// that this process has.
    #[must_use]
    pub fn envs<I, K, V>(mut self, variables: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.environment.extend(
            variables
                .into_iter()
                .map(|(name, value)| (name.as_ref().to_owned(), value.as_ref().to_owned())),
        );
        self
    }

    /// Sets the child's standard input.
    #[must_use]
    pub fn stdin(mut self, stdio: impl Into<ChildStdio>) -> Self {
        self.stdin = stdio.into();
        self
    }

    /// Sets the child's standard output.
    #[must_use]
    pub fn stdout(mut self, stdio: impl Into<ChildStdio>) -> Self {
        self.stdout = stdio.into();
        self
    }

    /// Sets the child's standard error.
    #[must_use]
    pub fn stderr(mut self, stdio: impl Into<ChildStdio>) -> Self {
        self.stderr = stdio.into();
        self
    }

    /// Starts the child as [`std::process::Command`] does, with this process's own access
    /// lists on its objects. For a program that is not one of ours, run inside
    /// [`with_default_access`].
    ///
    /// # Errors
    ///
    /// The error of `Command::spawn`.
    pub fn spawn(self) -> io::Result<ChildProcess> {
        let mut command = Command::new(&self.program);
        command.args(&self.arguments).envs(self.environment.iter().map(|(n, v)| (n, v)));
        command.stdin(self.stdin.into_stdio());
        command.stdout(self.stdout.into_stdio());
        command.stderr(self.stderr.into_stdio());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(windows::NO_CONSOLE_WINDOW);
        }
        command.spawn().map(ChildProcess::from)
    }
}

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

/// Starts `request` so that the child's process and its first thread are born restricted:
/// the user's other programs can query, wait for and end the child, and nothing more, from
/// the first instant. The handle in the returned [`ChildProcess`] keeps full access.
///
/// On Windows, after [`HardeningScope::Daemon`](crate::memory::HardeningScope::Daemon),
/// the child is created with the restricted access list as the explicit security
/// descriptor of its process and its primary thread, while the daemon's token default list
/// is the user's normal one again. So the child's token, the objects the loader and the
/// kernel make for it before `main`, and the pipes and children it makes later take the
/// normal list: the restricted list is the one thing set at birth, and the child's own
/// [`HardeningScope::Leaf`](crate::memory::HardeningScope::Leaf) hardening restricts its
/// default list, and sweeps its threads, from the first lines of `main`. Only the three
/// standard handles reach the child.
///
/// Make pipes for the child in [`spawn_restricted_after`], or in [`with_default_access`]:
/// the pipes of [`std::io::pipe`] made outside one are made under the restricted list,
/// which the child could not open its end of.
///
/// Without that hardening, and on other systems, it starts the child as usual.
///
/// # Errors
///
/// The error of the child's creation, or the one that kept the restricted list from
/// coming back, in which case the child, if it started, is killed.
pub fn spawn_restricted(request: ChildRequest) -> io::Result<ChildProcess> {
    crate::memory::spawn_restricted(request)
}

/// [`with_default_access`] for `prepare`, then [`spawn_restricted`] for the request it
/// returns, as one step: for a restricted child that needs pipes. `prepare` makes the
/// pipes, gives the child its ends through the request, and returns ours beside it.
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
    prepare: impl FnOnce() -> io::Result<(ChildRequest, P)>,
) -> io::Result<(ChildProcess, P)> {
    crate::memory::spawn_restricted_after(prepare)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test binary listing its tests, which ends in success and prints to stdout.
    fn list_tests_request() -> ChildRequest {
        ChildRequest::new(std::env::current_exe().unwrap()).args(["--list"])
    }

    #[test]
    fn unhardened_process_spawns_as_usual() {
        let status = spawn_restricted(list_tests_request()).unwrap().wait().unwrap();
        assert!(status.success(), "(test binary --list): expected success | received: {status}");

        let error = spawn_restricted(ChildRequest::new("chaveiro-no-such-program")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[test]
    fn unhardened_process_prepares_then_spawns() {
        let (mut child, kept) =
            spawn_restricted_after(|| Ok((list_tests_request(), "kept"))).unwrap();
        assert_eq!(kept, "kept");
        assert!(child.wait().unwrap().success());

        // What `prepare` refuses is the error, and nothing is spawned.
        let refused = spawn_restricted_after(|| {
            Err::<(ChildRequest, ()), _>(io::Error::other("(prepare): refused"))
        })
        .unwrap_err();
        assert_eq!(refused.to_string(), "(prepare): refused");
    }

    #[test]
    fn plain_spawn_runs_the_request() {
        let status = list_tests_request().spawn().unwrap().wait().unwrap();
        assert!(status.success(), "(test binary --list): expected success | received: {status}");
    }

    #[test]
    fn unhardened_process_runs_work_as_usual() {
        assert_eq!(with_default_access(|| 6 * 7).unwrap(), 42);
    }
}
