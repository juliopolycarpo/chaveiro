// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether another program is attached to a process to read or change it.
//!
//! On Linux a process that `ptrace` attached to has the attacher's id on the `TracerPid`
//! line of `/proc/<pid>/status`. A helper of the agent that hardens itself (`harden_process`)
//! is closed to new attachments by the user's other programs, so one that has a tracer after
//! it hardened was attached to before: in the first moments after its exec, or because it
//! was readable by the user. What such a helper says is not to be trusted. The record shows
//! a tracer that is attached now; one that attached, read and detached left nothing here.

use std::io;

/// The id that is attached to `pid` with `ptrace`, or `None` when none is. It is the id of
/// the attaching thread, which is the process id for a program with one thread. On systems
/// other than Linux the answer is always `None`: they have no such record to read.
///
/// # Errors
///
/// The error of reading `/proc/<pid>/status`, such as `NotFound` for a process that is
/// gone, or `InvalidData` when the file has no `TracerPid` line.
pub fn tracer_of(pid: u32) -> io::Result<Option<u32>> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        tracer_in_status(&status)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Ok(None)
    }
}

/// The tracer that the text of a `/proc/<pid>/status` file names: the number on its
/// `TracerPid` line, with `0` meaning none.
///
/// # Errors
///
/// `InvalidData` for text without that line or with something else than a number on it.
pub fn tracer_in_status(status: &str) -> io::Result<Option<u32>> {
    let line =
        status.lines().find_map(|line| line.strip_prefix("TracerPid:")).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "(status): expected a `TracerPid:` line | received: none",
            )
        })?;
    let tracer: u32 = line.trim().parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("(TracerPid): expected a process id | received: {:?}", line.trim()),
        )
    })?;
    Ok((tracer != 0).then_some(tracer))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the value")]
mod tests {
    use super::*;

    const UNTRACED: &str = "Name:\tchaveiro-prompt\nState:\tS (sleeping)\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";

    #[test]
    fn a_status_with_no_tracer_says_none_and_with_one_names_it() {
        assert_eq!(tracer_in_status(UNTRACED).unwrap(), None);
        let traced = UNTRACED.replace("TracerPid:\t0", "TracerPid:\t4242");
        assert_eq!(tracer_in_status(&traced).unwrap(), Some(4242));
    }

    #[test]
    fn a_status_without_the_line_or_with_text_on_it_is_an_error() {
        let missing = tracer_in_status("Name:\tx\nState:\tS\n").unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::InvalidData);
        let garbled = tracer_in_status("TracerPid:\tabc\n").unwrap_err();
        assert!(
            garbled.to_string().contains("\"abc\""),
            "(garbled line): expected the text to be named | received: {garbled}"
        );
    }

    #[test]
    fn a_process_that_is_not_traced_has_no_tracer() {
        // This test process: nothing attaches to it. Where a debugger runs the tests under
        // it, the tracer is that debugger, and the line is read all the same.
        let tracer = tracer_of(std::process::id()).unwrap();
        #[cfg(not(target_os = "linux"))]
        assert_eq!(tracer, None);
        #[cfg(target_os = "linux")]
        let _ = tracer;
    }

    /// A child this test attached to with `ptrace` is traced by this test process.
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    #[test]
    fn a_child_attached_to_with_ptrace_names_this_process_as_its_tracer() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        // SAFETY: `ptrace` with `PTRACE_ATTACH` on a child of this process, which the
        // kernel allows under every Yama setting; the other arguments are ignored.
        let attached = unsafe {
            libc::ptrace(
                libc::PTRACE_ATTACH,
                pid as libc::pid_t,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
        let attach_error = io::Error::last_os_error();
        let tracer = tracer_of(pid);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(attached, 0, "(PTRACE_ATTACH of a child): expected success | {attach_error}");
        // The kernel names the thread that attached, not its process: the test runs on a
        // thread of its own.
        // SAFETY: `gettid` takes no arguments and cannot fail.
        let thread = unsafe { libc::syscall(libc::SYS_gettid) };
        assert_eq!(
            tracer.unwrap().map(i64::from),
            Some(thread),
            "(attached child): expected the attaching thread of this process as the tracer"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_that_is_gone_is_an_error() {
        // Process ids are at most 2^22 on Linux; this one is beyond.
        let error = tracer_of(u32::MAX).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "(no such process): received {error}");
    }
}
