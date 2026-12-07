// SPDX-License-Identifier: GPL-3.0-or-later

//! Termination signals, carried out of the signal handler through a pipe.
//!
//! A signal handler may call almost nothing. This one writes the signal number to a pipe
//! and returns; a thread reads the pipe and does the real work. The signals are not
//! blocked instead and waited for, because a blocked signal stays blocked in every child
//! the process starts.

#![allow(unsafe_code)]

use std::io::{self, Read};
use std::mem;
use std::os::fd::{AsRawFd, IntoRawFd};
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;

use super::{Termination, dispatch};

/// The signals that ask a process to end and can be caught.
const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// The writing end of the pipe, for the handler. `-1` until [`listen`] has opened it.
static PIPE_WRITER: AtomicI32 = AtomicI32::new(-1);

pub(super) fn listen() -> io::Result<()> {
    let (mut reader, writer) = io::pipe()?;
    // The handler must never block: a full pipe means requests are already waiting.
    set_nonblocking(writer.as_raw_fd())?;
    // The pipe lives as long as the process; the handler holds the descriptor from here.
    PIPE_WRITER.store(writer.into_raw_fd(), Ordering::SeqCst);

    thread::Builder::new().name("termination".to_owned()).spawn(move || {
        let mut signal = [0_u8; 1];
        while reader.read_exact(&mut signal).is_ok() {
            if let Some(termination) = termination_for(libc::c_int::from(signal[0])) {
                dispatch(termination);
            }
        }
    })?;

    for signal in SIGNALS {
        install_handler(signal)?;
    }
    Ok(())
}

/// What a signal number asks for.
fn termination_for(signal: libc::c_int) -> Option<Termination> {
    match signal {
        libc::SIGINT => Some(Termination::Interrupt),
        libc::SIGTERM => Some(Termination::Terminate),
        libc::SIGHUP => Some(Termination::Hangup),
        _ => None,
    }
}

fn set_nonblocking(descriptor: libc::c_int) -> io::Result<()> {
    // SAFETY: `descriptor` is an open pipe end owned by the caller; F_GETFL reads its flags.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above; F_SETFL takes the flags as an int.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn install_handler(signal: libc::c_int) -> io::Result<()> {
    // SAFETY: an all-zero sigaction is a valid value to fill in.
    let mut action: libc::sigaction = unsafe { mem::zeroed() };
    action.sa_sigaction = note_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // A system call the signal interrupts is restarted, so the rest of the program does
    // not start seeing EINTR.
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: `sa_mask` is a writable signal set inside `action`.
    unsafe { libc::sigemptyset(&raw mut action.sa_mask) };
    // SAFETY: `action` is fully initialized and `note_signal` only does what a handler may.
    if unsafe { libc::sigaction(signal, &raw const action, ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The signal handler: one `write`, which is on the list of calls a handler may make.
extern "C" fn note_signal(signal: libc::c_int) {
    let descriptor = PIPE_WRITER.load(Ordering::SeqCst);
    if descriptor < 0 {
        return;
    }
    // The interrupted code may be between a failed call and its look at `errno`, and the
    // write below may change it.
    let errno = errno_location();
    // SAFETY: when not null, the location is this thread's `errno`, always readable.
    let saved = if errno.is_null() { 0 } else { unsafe { *errno } };
    // Signal numbers handled here are below 256.
    let number = u8::try_from(signal).unwrap_or(0);
    // SAFETY: `descriptor` is the pipe opened in `listen`, never closed, and `number` is
    // one readable byte. A full pipe makes the write fail, which is fine: requests are
    // already waiting to be read.
    unsafe { libc::write(descriptor, (&raw const number).cast(), 1) };
    if !errno.is_null() {
        // SAFETY: as above, and always writable.
        unsafe { *errno = saved };
    }
}

/// Where this thread keeps `errno`, or null on a system this code does not know.
fn errno_location() -> *mut libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: the call takes no arguments and returns a valid thread-local location.
    return unsafe { libc::__errno_location() };
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    // SAFETY: as above.
    return unsafe { libc::__error() };
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    return ptr::null_mut();
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::super::on_termination;
    use super::*;

    fn send_to_self(signal: libc::c_int) {
        // SAFETY: sends a signal this process handles to itself.
        let sent =
            unsafe { libc::kill(libc::c_int::try_from(std::process::id()).unwrap(), signal) };
        assert_eq!(sent, 0, "(kill): expected 0 | received: {}", io::Error::last_os_error());
    }

    #[test]
    fn signals_map_to_what_they_ask_for() {
        assert_eq!(termination_for(libc::SIGINT), Some(Termination::Interrupt));
        assert_eq!(termination_for(libc::SIGTERM), Some(Termination::Terminate));
        assert_eq!(termination_for(libc::SIGHUP), Some(Termination::Hangup));
        assert_eq!(termination_for(libc::SIGUSR1), None);
    }

    // One test for the whole flow: the registration is process-wide and happens once.
    #[test]
    fn a_signal_reaches_the_callback_instead_of_killing_the_process() {
        let (seen, requests) = mpsc::channel();
        on_termination(move |termination| {
            let _ = seen.send(termination);
        })
        .unwrap();

        for (signal, expected) in [
            (libc::SIGTERM, Termination::Terminate),
            (libc::SIGINT, Termination::Interrupt),
            (libc::SIGHUP, Termination::Hangup),
        ] {
            send_to_self(signal);
            let received = requests.recv_timeout(Duration::from_secs(5));
            assert_eq!(received, Ok(expected), "signal {signal}");
        }

        let second = on_termination(|_| {}).unwrap_err();
        assert_eq!(second.kind(), io::ErrorKind::AlreadyExists, "received: {second}");
    }
}
