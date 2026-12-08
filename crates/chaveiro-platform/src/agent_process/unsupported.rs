// SPDX-License-Identifier: GPL-3.0-or-later

//! Unixes other than Linux: the listener of a socket cannot be named
//! (`chaveiro-peercred` reads `SO_PEERCRED` on Linux only), so no process is ever held.

use std::io;
use std::path::Path;
use std::time::Duration;

use super::Ending;

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "(agent process): expected a system where the kernel names a socket's listener | \
         received: this one",
    )
}

/// Never made: every way to get one fails first.
#[derive(Debug)]
pub(super) enum ProcessHandle {}

impl ProcessHandle {
    pub(super) fn open(_process_id: u32) -> io::Result<Self> {
        Err(unsupported())
    }

    pub(super) fn wait_for_exit(&self, _timeout: Duration) -> io::Result<bool> {
        match *self {}
    }
}

pub(super) fn end(handle: &ProcessHandle, _process_id: u32, _wait: Duration) -> io::Result<Ending> {
    match *handle {}
}

pub(super) fn running_from(_executable: &Path) -> io::Result<Vec<(u32, ProcessHandle)>> {
    Err(unsupported())
}
