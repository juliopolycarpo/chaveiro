// SPDX-License-Identifier: GPL-3.0-or-later

//! The relay as a child process: what the listener starts through WSL interop.

use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::listener::{RelayLink, RelayProcess};

/// A relay started by [`start_child_relay`].
#[derive(Debug)]
pub struct ChildRelay {
    child: Child,
}

impl RelayProcess for ChildRelay {
    fn end(&mut self) {
        // It may have exited already, which makes the kill fail; the wait reaps it either way.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts `program` with `arguments`, its standard input and output as the link. Its
/// standard error is the listener's, so what the relay reports lands in the same log.
///
/// # Errors
///
/// The program could not be started.
pub fn start_child_relay(program: &Path, arguments: &[OsString]) -> io::Result<RelayLink> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let (Some(writer), Some(reader)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "(relay process): expected piped standard input and output | received: none",
        ));
    };
    Ok(RelayLink {
        reader: Box::new(reader),
        writer: Box::new(writer),
        process: Box::new(ChildRelay { child }),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::path::PathBuf;

    use super::*;

    /// A program on every test machine that exits at once, and its arguments.
    fn program_that_exits() -> (PathBuf, Vec<OsString>) {
        if cfg!(windows) {
            let system = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
            (Path::new(&system).join("System32").join("cmd.exe"), vec!["/c".into(), "exit".into()])
        } else {
            (PathBuf::from("/bin/sh"), vec!["-c".into(), "exit 0".into()])
        }
    }

    #[test]
    fn a_relay_that_exits_ends_its_link_and_is_reaped() {
        let (program, arguments) = program_that_exits();
        let RelayLink { mut reader, writer, mut process } =
            start_child_relay(&program, &arguments).unwrap();
        drop(writer);
        let mut output = Vec::new();
        reader.read_to_end(&mut output).unwrap();
        assert!(output.is_empty(), "received: {output:?}");
        process.end();
    }

    #[test]
    fn a_program_that_does_not_exist_is_an_error() {
        let missing = std::env::temp_dir().join("chaveiro-wsl-test-missing-relay");
        let error = start_child_relay(&missing, &[]).err().expect("expected a start failure");
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }
}
