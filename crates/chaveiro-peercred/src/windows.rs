// SPDX-License-Identifier: MIT OR Apache-2.0

//! Windows: named pipe client PID, process handles and `NtQueryInformationProcess`.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;

use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, LocalFree, NTSTATUS, RtlNtStatusToDosError,
    UNICODE_STRING, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetProcessId, GetProcessTimes, OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_BASIC_INFORMATION,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

use crate::{Peer, PinStrength, ProcessInfo};

/// An open handle to the peer process. Windows does not hand its PID to another process
/// while the handle stays open.
#[derive(Debug)]
pub(crate) struct Pin {
    process: OwnedHandle,
}

pub(crate) fn peer_of_named_pipe(server_end: BorrowedHandle<'_>) -> io::Result<Peer> {
    let mut process_id = 0u32;
    // SAFETY: the pipe handle is borrowed for the call and `process_id` is a writable u32.
    let ok = unsafe { GetNamedPipeClientProcessId(server_end.as_raw_handle(), &mut process_id) };
    if ok == 0 {
        return Err(os_error("GetNamedPipeClientProcessId", "a connected pipe server end"));
    }
    let process =
        open_process(process_id, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)?;
    // SAFETY: `process` is an open process handle for the duration of the call.
    let opened_id = unsafe { GetProcessId(process.as_raw_handle()) };
    if opened_id != process_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("(GetProcessId): expected PID {process_id} | received: {opened_id}"),
        ));
    }
    Ok(Peer { process_id, user_id: None, group_id: None, pin: Pin { process } })
}

/// The open process handle is always the strongest pin Windows offers.
pub(crate) fn pin_strength(_pin: &Pin) -> PinStrength {
    PinStrength::Pinned
}

pub(crate) fn is_alive(pin: &Pin, _process_id: u32) -> bool {
    // SAFETY: the handle is open and has SYNCHRONIZE access; a zero timeout only polls.
    let wait = unsafe { WaitForSingleObject(pin.process.as_raw_handle(), 0) };
    wait == WAIT_TIMEOUT
}

pub(crate) fn describe_pinned(pin: &Pin, process_id: u32) -> io::Result<ProcessInfo> {
    if !is_alive(pin, process_id) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("(peer process): expected PID {process_id} to be running | received: exited"),
        ));
    }
    describe_handle(&pin.process, process_id)
}

pub(crate) fn describe(process_id: u32) -> io::Result<ProcessInfo> {
    let process = open_process(process_id, PROCESS_QUERY_LIMITED_INFORMATION)?;
    describe_handle(&process, process_id)
}

/// Everything but the session ID is read through `process`; the session ID goes by PID,
/// which stays bound to this process while the handle is open.
fn describe_handle(process: &OwnedHandle, process_id: u32) -> io::Result<ProcessInfo> {
    let handle = process.as_raw_handle();
    let executable = image_path(handle, process_id)?;
    let name =
        executable.file_name().map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    Ok(ProcessInfo {
        process_id,
        parent_process_id: parent_process_id(handle).ok().flatten(),
        name,
        executable: Some(executable),
        command_line: command_line(handle).ok().flatten(),
        start_time: creation_time(handle).ok(),
        process_group_id: None,
        session_id: session_id(process_id).ok(),
    })
}

fn open_process(process_id: u32, access: PROCESS_ACCESS_RIGHTS) -> io::Result<OwnedHandle> {
    // SAFETY: OpenProcess takes plain values and returns null on failure.
    let handle = unsafe { OpenProcess(access, 0, process_id) };
    if handle.is_null() {
        return Err(os_error("OpenProcess", &format!("an openable PID {process_id}")));
    }
    // SAFETY: OpenProcess returned a new handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn image_path(process: HANDLE, process_id: u32) -> io::Result<PathBuf> {
    // Win32 paths are at most 32,767 UTF-16 units.
    const MAX_PATH_UNITS: usize = 32_768;
    let mut buffer = vec![0u16; 512];
    loop {
        let mut length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        // SAFETY: `buffer` is writable for `length` units and the handle is open.
        let ok = unsafe {
            QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                buffer.as_mut_ptr(),
                &mut length,
            )
        };
        if ok != 0 {
            buffer.truncate(usize::try_from(length).unwrap_or(0));
            return Ok(PathBuf::from(OsString::from_wide(&buffer)));
        }
        let error = io::Error::last_os_error();
        let too_small = error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32);
        if !too_small || buffer.len() >= MAX_PATH_UNITS {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "(QueryFullProcessImageNameW): expected the image path of PID {process_id} | \
                     received: {error}"
                ),
            ));
        }
        buffer.resize(buffer.len() * 2, 0);
    }
}

fn creation_time(process: HANDLE) -> io::Result<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the four FILETIMEs are writable and the handle is open.
    let ok = unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return Err(os_error("GetProcessTimes", "process times"));
    }
    Ok(u64::from(creation.dwHighDateTime) << 32 | u64::from(creation.dwLowDateTime))
}

fn session_id(process_id: u32) -> io::Result<u32> {
    let mut session = 0u32;
    // SAFETY: `session` is a writable u32.
    let ok = unsafe { ProcessIdToSessionId(process_id, &mut session) };
    if ok == 0 {
        return Err(os_error("ProcessIdToSessionId", "a session ID"));
    }
    Ok(session)
}

fn parent_process_id(process: HANDLE) -> io::Result<Option<u32>> {
    let mut information = PROCESS_BASIC_INFORMATION::default();
    let size = u32::try_from(size_of::<PROCESS_BASIC_INFORMATION>()).unwrap_or(u32::MAX);
    let mut written = 0u32;
    // SAFETY: `information` is a writable PROCESS_BASIC_INFORMATION of `size` bytes and
    // the handle is open.
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            ProcessBasicInformation,
            (&raw mut information).cast(),
            size,
            &mut written,
        )
    };
    if status < 0 {
        return Err(nt_error(status, "ProcessBasicInformation"));
    }
    Ok(u32::try_from(information.InheritedFromUniqueProcessId).ok().filter(|&id| id != 0))
}

/// The command line as `CommandLineToArgvW` splits it, or `None` when it is empty.
fn command_line(process: HANDLE) -> io::Result<Option<Vec<String>>> {
    let units = command_line_units(process)?;
    if units.is_empty() {
        // CommandLineToArgvW describes the *calling* process for an empty string.
        return Ok(None);
    }
    split_command_line(&units).map(Some)
}

fn command_line_units(process: HANDLE) -> io::Result<Vec<u16>> {
    let mut needed = 0u32;
    // SAFETY: a null buffer of length 0 is allowed and only reports the size in `needed`.
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            ProcessCommandLineInformation,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if status >= 0 || needed == 0 {
        return Err(nt_error(status, "ProcessCommandLineInformation size"));
    }
    // u64 words keep the UNICODE_STRING header aligned.
    let mut buffer = vec![0u64; usize::try_from(needed).unwrap_or(0).div_ceil(8)];
    let size = u32::try_from(buffer.len() * 8).unwrap_or(u32::MAX);
    // SAFETY: `buffer` is writable for `size` bytes and the handle is open.
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            ProcessCommandLineInformation,
            buffer.as_mut_ptr().cast(),
            size,
            &mut needed,
        )
    };
    if status < 0 {
        return Err(nt_error(status, "ProcessCommandLineInformation"));
    }
    if buffer.len() * 8 < size_of::<UNICODE_STRING>() {
        return Err(command_line_error(&format!("{} bytes", buffer.len() * 8)));
    }
    // SAFETY: the buffer is 8-byte aligned, holds at least one UNICODE_STRING, and the
    // call above wrote one at its start.
    let header = unsafe { buffer.as_ptr().cast::<UNICODE_STRING>().read() };

    // The string follows the header inside `buffer`. Locate it by offset instead of trusting
    // the pointer, so a malformed header cannot make us read outside the buffer.
    let offset = header.Buffer.addr().wrapping_sub(buffer.as_ptr().addr());
    let units: Vec<u16> = buffer
        .iter()
        .flat_map(|word| {
            let bytes = word.to_ne_bytes();
            [
                u16::from_ne_bytes([bytes[0], bytes[1]]),
                u16::from_ne_bytes([bytes[2], bytes[3]]),
                u16::from_ne_bytes([bytes[4], bytes[5]]),
                u16::from_ne_bytes([bytes[6], bytes[7]]),
            ]
        })
        .collect();
    let start = offset / 2;
    let end = start.checked_add(usize::from(header.Length / 2));
    let text =
        end.filter(|_| offset % 2 == 0).and_then(|end| units.get(start..end)).ok_or_else(|| {
            command_line_error(&format!(
                "{} bytes at offset {offset} of a {}-byte buffer",
                header.Length,
                buffer.len() * 8
            ))
        })?;
    Ok(text.to_vec())
}

fn command_line_error(received: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "(ProcessCommandLineInformation): expected a UNICODE_STRING inside the buffer | \
             received: {received}"
        ),
    )
}

fn split_command_line(units: &[u16]) -> io::Result<Vec<String>> {
    let mut terminated = Vec::with_capacity(units.len() + 1);
    terminated.extend_from_slice(units);
    terminated.push(0);
    let mut count = 0i32;
    // SAFETY: `terminated` is NUL-terminated and outlives the call; `count` is writable.
    let argv = unsafe { CommandLineToArgvW(terminated.as_ptr(), &mut count) };
    if argv.is_null() {
        return Err(os_error("CommandLineToArgvW", "a split command line"));
    }
    let argv = LocalArgv(argv);
    let count = usize::try_from(count).unwrap_or(0);
    // SAFETY: CommandLineToArgvW returned `count` argument pointers, which stay valid until
    // `argv` frees them.
    let arguments = unsafe { std::slice::from_raw_parts(argv.0, count) };
    Ok(arguments.iter().map(|&argument| wide_c_string(argument)).collect())
}

/// Reads a NUL-terminated UTF-16 string from the `CommandLineToArgvW` allocation.
fn wide_c_string(pointer: *const u16) -> String {
    let mut length = 0usize;
    loop {
        let unit_pointer = pointer.wrapping_add(length);
        // SAFETY: every argument CommandLineToArgvW returns is NUL-terminated, and the loop
        // stops at the terminator, so `unit_pointer` stays inside the string.
        let unit = unsafe { *unit_pointer };
        if unit == 0 {
            break;
        }
        length += 1;
    }
    // SAFETY: the `length` units before the terminator were just read and are initialized.
    let units = unsafe { std::slice::from_raw_parts(pointer, length) };
    String::from_utf16_lossy(units)
}

/// Frees the array CommandLineToArgvW allocates.
struct LocalArgv(*mut *mut u16);

impl Drop for LocalArgv {
    fn drop(&mut self) {
        // SAFETY: the pointer came from CommandLineToArgvW, which allocates with LocalAlloc,
        // and is freed exactly once.
        unsafe { LocalFree(self.0.cast()) };
    }
}

fn os_error(function: &str, expected: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("({function}): expected {expected} | received: {error}"))
}

fn nt_error(status: NTSTATUS, query: &str) -> io::Error {
    // SAFETY: RtlNtStatusToDosError takes a plain value.
    let code = unsafe { RtlNtStatusToDosError(status) };
    let error = io::Error::from_raw_os_error(code as i32);
    io::Error::new(
        error.kind(),
        format!(
            "(NtQueryInformationProcess): expected {query} | received: {status:#010x} ({error})"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{self, ConnectedChild};
    use std::fs::{File, OpenOptions};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::Foundation::{ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    /// The server end of a real named pipe with one instance and a name no other test uses.
    struct PipeServer {
        name: String,
        server_end: OwnedHandle,
    }

    impl PipeServer {
        fn create() -> PipeServer {
            let name = format!(r"\\.\pipe\{}", test_support::unique_name("pipe"));
            let wide: Vec<u16> =
                std::ffi::OsStr::new(&name).encode_wide().chain(std::iter::once(0)).collect();
            // SAFETY: `wide` is NUL-terminated and outlives the call; null security
            // attributes select the default.
            let handle = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    4096,
                    4096,
                    0,
                    std::ptr::null(),
                )
            };
            assert_ne!(
                handle,
                INVALID_HANDLE_VALUE,
                "(CreateNamedPipeW {name}): {}",
                io::Error::last_os_error()
            );
            // SAFETY: CreateNamedPipeW returned a new handle that nothing else owns.
            let server_end = unsafe { OwnedHandle::from_raw_handle(handle) };
            PipeServer { name, server_end }
        }

        /// Completes the connection of a client that has already opened the pipe.
        fn accept(&self) {
            // SAFETY: the server end is open; a null OVERLAPPED makes the call synchronous.
            let ok =
                unsafe { ConnectNamedPipe(self.server_end.as_raw_handle(), std::ptr::null_mut()) };
            let error = io::Error::last_os_error();
            assert!(
                ok != 0 || error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32),
                "(ConnectNamedPipe {}): expected a connected client | received: {error}",
                self.name
            );
        }

        fn connect_client(&self) -> File {
            OpenOptions::new().read(true).write(true).open(&self.name).unwrap()
        }
    }

    #[test]
    fn same_process_client_is_this_process() {
        let server = PipeServer::create();
        let _client = server.connect_client();
        server.accept();

        let peer = Peer::of_named_pipe(server.server_end.as_handle()).unwrap();
        assert_eq!(peer.process_id(), std::process::id());
        assert_eq!(peer.user_id(), None);
        assert_eq!(peer.group_id(), None);
        assert_eq!(peer.pin_strength(), PinStrength::Pinned);
        assert!(peer.is_alive());

        let info = peer.process().unwrap();
        assert_eq!(info.process_id, std::process::id());
        assert_eq!(info.name, test_support::current_executable_name());
        assert_eq!(info.process_group_id, None);
        assert_eq!(info.session_id, Some(session_id(std::process::id()).unwrap()));
        let arguments = info.command_line.unwrap();
        assert!(!arguments.is_empty());
    }

    #[test]
    fn unconnected_pipe_has_no_peer() {
        let server = PipeServer::create();
        let error = Peer::of_named_pipe(server.server_end.as_handle()).unwrap_err();
        assert!(
            error.to_string().starts_with("(GetNamedPipeClientProcessId): expected a connected"),
            "received: {error}"
        );
    }

    #[test]
    fn child_client_is_the_child_and_is_not_described_after_it_dies() {
        if let Some(pipe_name) = test_support::child_target() {
            let _connection = OpenOptions::new().read(true).write(true).open(pipe_name).unwrap();
            test_support::hold_connection_until_stdin_closes();
            return;
        }
        let server = PipeServer::create();
        let mut child = ConnectedChild::spawn(
            "windows::tests::child_client_is_the_child_and_is_not_described_after_it_dies",
            &server.name,
        );
        server.accept();

        let peer = Peer::of_named_pipe(server.server_end.as_handle()).unwrap();
        assert_eq!(peer.process_id(), child.id());
        assert!(peer.is_alive());
        let info = peer.process().unwrap();
        assert_eq!(info.parent_process_id, Some(std::process::id()));
        assert_eq!(info.name, test_support::current_executable_name());
        let parents = info.ancestors(1);
        assert_eq!(parents.len(), 1);
        assert_eq!(parents[0].process_id, std::process::id());

        child.kill_and_reap();
        assert!(!peer.is_alive());
        let error = peer.process().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
    }

    #[test]
    fn command_line_split_follows_windows_quoting() {
        let line: Vec<u16> =
            r#"C:\Program Files\ssh.exe -T "git@host name" a\\"b"#.encode_utf16().collect();
        assert_eq!(
            split_command_line(&line).unwrap(),
            [r"C:\Program", r"Files\ssh.exe", "-T", "git@host name", r#"a\b"#]
        );
    }
}
