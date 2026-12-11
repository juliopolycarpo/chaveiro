// SPDX-License-Identifier: MIT OR Apache-2.0

//! Helpers for tests that need a peer in another process.
//!
//! The child is this test binary run again on a single test, with the address to connect
//! to in an environment variable. The test sees the variable, plays the client, and exits
//! when its stdin closes.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

const CHILD_TARGET_ENV: &str = "CHAVEIRO_PEERCRED_TEST_CHILD_TARGET";
const CONNECTED_MARKER: &str = "chaveiro-peercred-test-child-connected";

/// The address to connect to when this process is the child half of a test.
pub(crate) fn child_target() -> Option<String> {
    std::env::var(CHILD_TARGET_ENV).ok()
}

/// Child side: report the connection to the parent, then wait until it closes our stdin.
pub(crate) fn hold_connection_until_stdin_closes() {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "\n{CONNECTED_MARKER}").unwrap();
    stdout.flush().unwrap();
    drop(stdout);
    let mut sink = Vec::new();
    std::io::stdin().read_to_end(&mut sink).unwrap();
}

/// A connected child process, killed and reaped on drop.
pub(crate) struct ConnectedChild {
    child: Child,
    _stdin: ChildStdin,
}

impl ConnectedChild {
    /// Runs `test_name` (a path such as `linux::tests::child_peer`) in a new process that
    /// connects to `target`, and returns once the child reports the connection.
    pub(crate) fn spawn(test_name: &str, target: &str) -> ConnectedChild {
        Self::spawn_command(test_name, target, None, &[])
    }

    /// Like [`ConnectedChild::spawn`], with the child started in `directory`.
    pub(crate) fn spawn_in(
        test_name: &str,
        target: &str,
        directory: &std::path::Path,
    ) -> ConnectedChild {
        Self::spawn_command(test_name, target, Some(directory), &[])
    }

    /// Like [`ConnectedChild::spawn`], with the test binary started by `wrapper`: a program
    /// and its arguments that end by running the command line they are given, such as
    /// `["unshare", "-Ur"]`.
    #[cfg(target_os = "linux")]
    pub(crate) fn spawn_through(wrapper: &[&str], test_name: &str, target: &str) -> ConnectedChild {
        Self::spawn_command(test_name, target, None, wrapper)
    }

    fn spawn_command(
        test_name: &str,
        target: &str,
        directory: Option<&std::path::Path>,
        wrapper: &[&str],
    ) -> ConnectedChild {
        let mut command = match wrapper.split_first() {
            Some((program, arguments)) => {
                let mut command = Command::new(program);
                command.args(arguments).arg(std::env::current_exe().unwrap());
                command
            }
            None => Command::new(std::env::current_exe().unwrap()),
        };
        command
            .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_TARGET_ENV, target)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(directory) = directory {
            command.current_dir(directory);
        }
        let mut child = command.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut seen = Vec::new();
        for line in stdout.lines() {
            let line = line.unwrap();
            if line.contains(CONNECTED_MARKER) {
                return ConnectedChild { child, _stdin: stdin };
            }
            seen.push(line);
        }
        let status = child.wait().unwrap();
        panic!(
            "(test child): expected a line containing {CONNECTED_MARKER:?} | received: exit \
             {status} after {seen:?}"
        );
    }

    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    /// Kills the child and waits for it, so its PID is released.
    pub(crate) fn kill_and_reap(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for ConnectedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A name no other test or concurrent test run uses.
pub(crate) fn unique_name(label: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("chaveiro-peercred-{label}-{}-{sequence}-{nanos}", std::process::id())
}

/// The file name of this test binary, as [`crate::ProcessInfo::name`] should report it.
pub(crate) fn current_executable_name() -> String {
    std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().into_owned()
}
