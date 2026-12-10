// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-agent` executable's command line, run as a user runs it: what it prints,
//! where, and the status it exits with.
//!
//! Every run gets a directory of its own for the configuration, the state, the cache and
//! the endpoints, so none of them can reach an agent or a configuration of the machine's
//! user, and a run that wrongly started serving would listen on endpoints nobody uses.

// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The longest a run may take. A daemon that wrongly started would never end.
const DEADLINE: Duration = Duration::from_secs(60);

/// A directory the agent is pointed at, removed on drop.
struct Sandbox {
    directory: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-agent-command-line-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("home")).unwrap();
        Self { directory }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    /// Runs the agent with `arguments`, killing it at the deadline.
    fn run(&self, arguments: &[&Path]) -> Output {
        let text = |path: PathBuf| path.display().to_string().replace('\\', "/");
        let mut child = Command::new(env!("CARGO_BIN_EXE_chaveiro-agent"))
            .args(arguments)
            .env("CHAVEIRO_CONFIG_DIR", text(self.path("config")))
            .env("CHAVEIRO_STATE_DIR", text(self.path("state")))
            .env("CHAVEIRO_CACHE_DIR", text(self.path("cache")))
            .env("CHAVEIRO_RUNTIME_DIR", text(self.path("run")))
            .env("CHAVEIRO_PIPE_PREFIX", format!("command-line-{}", std::process::id()))
            .env("HOME", text(self.path("home")))
            .env("USERPROFILE", text(self.path("home")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > DEADLINE {
                child.kill().unwrap();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "(chaveiro-agent {arguments:?}): expected it to end | received: still running \
                     after {DEADLINE:?}; stderr: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            thread::sleep(Duration::from_millis(20));
        }
        child.wait_with_output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn a_config_path_that_does_not_exist_is_an_error_and_nothing_starts() {
    let sandbox = Sandbox::new("missing-config");
    let typo = sandbox.path("confg.toml");

    let output = sandbox.run(&[Path::new("--config"), &typo]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "(exit status): expected 1 | stderr: {stderr}");
    assert!(
        stderr.contains("expected a file that exists | received: no such file"),
        "(stderr): expected the missing --config file named | received: {stderr}"
    );
}
