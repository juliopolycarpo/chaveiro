// SPDX-License-Identifier: GPL-3.0-or-later

//! The parent's console for a GUI-subsystem process.
//!
//! The loader hands such a process no standard handles unless the parent redirected
//! them. `AttachConsole` joins the parent's console, but the standard handles stay empty:
//! each one is set to a new handle on `CONOUT$`, which Rust's `print!` reads on every call.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::OpenOptions;
use std::os::windows::io::IntoRawHandle;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE,
    STD_OUTPUT_HANDLE, SetStdHandle,
};

/// The streams a command prints to.
const OUTPUT_STREAMS: [STD_HANDLE; 2] = [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];

/// What the process has for `stream` now.
fn handle_of(stream: STD_HANDLE) -> *mut c_void {
    // SAFETY: `GetStdHandle` only reads the process's own table of standard handles.
    unsafe { GetStdHandle(stream) }
}

/// Whether `handle`, as `GetStdHandle` returns it, is a stream the program can write to:
/// null for a process started without one, and invalid for a failure.
fn is_stream(handle: *mut c_void) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

/// The output streams for which `handle_of` finds no stream.
fn streams_without_a_handle(handle_of: impl Fn(STD_HANDLE) -> *mut c_void) -> Vec<STD_HANDLE> {
    OUTPUT_STREAMS.into_iter().filter(|&stream| !is_stream(handle_of(stream))).collect()
}

pub(super) fn attach_parent_console() {
    let missing = streams_without_a_handle(handle_of);
    if missing.is_empty() {
        return;
    }
    // SAFETY: no pointers are passed. Failing means the parent has no console (a
    // process started at logon), and `ERROR_ACCESS_DENIED` that this one has a console.
    let attached = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } != 0
        || unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
    if !attached {
        return;
    }
    for stream in missing {
        // The handle is never closed: it is the process's standard handle until the
        // process ends.
        let Ok(console) = OpenOptions::new().write(true).open("CONOUT$") else { return };
        // SAFETY: the handle is open and owned by nobody else, because `into_raw_handle`
        // gave up the file's claim on it.
        unsafe { SetStdHandle(stream, console.into_raw_handle()) };
    }
}

#[cfg(test)]
mod tests {
    use std::ptr;

    use super::*;

    #[test]
    fn a_null_or_invalid_handle_is_no_stream() {
        assert!(!is_stream(ptr::null_mut()), "(null handle): expected no stream");
        assert!(!is_stream(INVALID_HANDLE_VALUE), "(invalid handle): expected no stream");
        assert!(is_stream(ptr::dangling_mut()), "(open handle): expected a stream");
    }

    #[test]
    fn only_the_streams_without_a_handle_are_attached() {
        let given = |stream: STD_HANDLE| {
            if stream == STD_OUTPUT_HANDLE { ptr::dangling_mut() } else { ptr::null_mut() }
        };
        assert_eq!(streams_without_a_handle(given), [STD_ERROR_HANDLE]);
        assert_eq!(
            streams_without_a_handle(|_| ptr::null_mut()),
            [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
        );
        assert!(streams_without_a_handle(|_| ptr::dangling_mut()).is_empty());
    }

    #[test]
    fn streams_the_parent_gave_are_left_as_they_are() {
        // The test harness captures both streams, so there is nothing to attach.
        let before = OUTPUT_STREAMS.map(handle_of);
        assert!(
            before.into_iter().all(is_stream),
            "(test harness): expected captured output and error streams | received: {before:?}"
        );

        attach_parent_console();

        assert_eq!(OUTPUT_STREAMS.map(handle_of), before, "(standard handles): expected no change");
    }
}
