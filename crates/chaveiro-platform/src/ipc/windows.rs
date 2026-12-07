// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: a named pipe only its owner can open.
//!
//! The default security of a named pipe lets every user on the machine read from it, and
//! a pipe name is taken by whoever creates it first. So the listener creates the pipe
//! with an access list naming the current user alone and rejects remote clients, and the
//! connecting side checks who owns the pipe it reached before sending anything.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chaveiro_peercred::Peer;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::unsupported_endpoint;
use crate::paths::Endpoint;

/// Threads waiting for a client, each on its own pipe instance. A client that arrives
/// while one instance is being handed over finds another, instead of "pipe busy".
const ACCEPTORS: usize = 4;

/// Kernel buffer size hint for each direction. An agent frame larger than this still goes
/// through; it only takes more than one write.
const BUFFER_SIZE: u32 = 64 * 1024;

fn pipe_path(endpoint: &Endpoint) -> io::Result<String> {
    match endpoint {
        Endpoint::NamedPipe(name) => Ok(format!(r"\\.\pipe\{name}")),
        Endpoint::UnixSocket(_) => Err(unsupported_endpoint(endpoint, "a named pipe")),
    }
}

/// `text` as a NUL-terminated UTF-16 string.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error(call: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("({call}): expected success | received: {error}"))
}

/// A buffer from the system's local heap, freed on drop.
struct LocalAllocation(*mut core::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a system call documented to allocate with
        // `LocalAlloc`, and is freed exactly once.
        unsafe { LocalFree(self.0) };
    }
}

/// The user this process runs as: the `TOKEN_USER` structure with the SID it points into.
struct CurrentUser {
    // u64 elements give the alignment `TOKEN_USER` needs. 128 bytes hold the structure
    // and the largest possible SID (68 bytes).
    buffer: [u64; 16],
}

impl CurrentUser {
    fn query() -> io::Result<Self> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: the pseudo handle of the current process is always valid.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: `token` is a writable handle slot.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        // SAFETY: `OpenProcessToken` succeeded, so `token` is an open handle this code owns.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };

        let mut user = Self { buffer: [0; 16] };
        let mut written = 0_u32;
        // SAFETY: the buffer is writable for the length passed and aligned for TOKEN_USER.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.buffer.as_mut_ptr().cast(),
                size_of_val(&user.buffer) as u32,
                &raw mut written,
            )
        };
        if ok == 0 {
            return Err(last_error("GetTokenInformation(TokenUser)"));
        }
        Ok(user)
    }

    fn sid(&self) -> PSID {
        // SAFETY: `query` filled the buffer with a TOKEN_USER, for which it is aligned.
        unsafe { (*self.buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// The SID in its `S-1-5-21-...` form.
    fn sid_string(&self) -> io::Result<String> {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the SID is valid while `self` lives, and `text` is a writable slot.
        if unsafe { ConvertSidToStringSidW(self.sid(), &raw mut text) } == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let _free = LocalAllocation(text.cast());
        let mut length = 0;
        loop {
            // SAFETY: the system returned a NUL-terminated string and the loop stops at
            // the NUL, so the offset stays inside the allocation.
            let unit = unsafe { text.add(length) };
            // SAFETY: `unit` points at a code unit of that string or at its NUL.
            if unsafe { *unit } == 0 {
                break;
            }
            length += 1;
        }
        // SAFETY: `length` code units before the NUL were just read from this allocation.
        let units = unsafe { std::slice::from_raw_parts(text, length) };
        Ok(String::from_utf16_lossy(units))
    }
}

struct Shared {
    path: Vec<u16>,
    /// Owner and access list of every instance: the current user, and nobody else.
    security: Vec<u16>,
    closing: AtomicBool,
}

impl Shared {
    fn create_instance(&self, first: bool) -> io::Result<OwnedHandle> {
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `security` is NUL-terminated and `descriptor` is a writable slot.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                self.security.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("ConvertStringSecurityDescriptorToSecurityDescriptorW"));
        }
        let _free = LocalAllocation(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // The first instance must be the one that creates the pipe: if the name exists
        // already, someone else owns it.
        let open_mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        // SAFETY: the name is NUL-terminated and the attributes outlive the call.
        let handle = unsafe {
            CreateNamedPipeW(
                self.path.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER_SIZE,
                BUFFER_SIZE,
                0,
                &raw const attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            if first && error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "(pipe name): expected an unused name | received: a pipe with that name exists",
                ));
            }
            return Err(last_error("CreateNamedPipeW"));
        }
        // SAFETY: the call succeeded, so `handle` is an open handle this code owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

/// Waits for a client on `instance`.
fn wait_for_client(instance: &OwnedHandle) -> io::Result<()> {
    // SAFETY: `instance` is an open pipe server handle in blocking mode, so no OVERLAPPED
    // structure is needed.
    if unsafe { ConnectNamedPipe(instance.as_raw_handle(), ptr::null_mut()) } != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    // The client connected between the creation of the instance and this call.
    if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) { Ok(()) } else { Err(error) }
}

fn accept_loop(
    shared: &Shared,
    first: Option<OwnedHandle>,
    accepted: &Sender<io::Result<OwnedHandle>>,
) {
    let mut ready = first;
    while !shared.closing.load(Ordering::Acquire) {
        let instance = match ready.take().map_or_else(|| shared.create_instance(false), Ok) {
            Ok(instance) => instance,
            Err(error) => {
                if accepted.send(Err(error)).is_err() {
                    return;
                }
                // Out of handles or memory: do not spin while it lasts.
                thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        match wait_for_client(&instance) {
            _ if shared.closing.load(Ordering::Acquire) => return,
            Ok(()) => {
                if accepted.send(Ok(instance)).is_err() {
                    return;
                }
            }
            // A client that connected and left before it was accepted.
            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA as i32) => {}
            Err(error) => {
                if accepted.send(Err(error)).is_err() {
                    return;
                }
            }
        }
    }
}

pub(super) struct Listener {
    shared: Arc<Shared>,
    accepted: Mutex<Receiver<io::Result<OwnedHandle>>>,
    acceptors: Vec<JoinHandle<()>>,
    path: String,
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener").field("path", &self.path).finish_non_exhaustive()
    }
}

impl Listener {
    pub(super) fn bind(endpoint: &Endpoint) -> io::Result<Self> {
        let path = pipe_path(endpoint)?;
        let sid = CurrentUser::query()?.sid_string()?;
        let shared = Arc::new(Shared {
            path: wide(&path),
            // Owner: the user, even when the process is elevated and would default to the
            // Administrators group. Protected access list with one entry: all access for
            // the user.
            security: wide(&format!("O:{sid}D:P(A;;GA;;;{sid})")),
            closing: AtomicBool::new(false),
        });
        let mut first = Some(shared.create_instance(true)?);

        let (sender, receiver) = mpsc::channel();
        let acceptors = (0..ACCEPTORS)
            .map(|index| {
                let (shared, sender, first) = (Arc::clone(&shared), sender.clone(), first.take());
                thread::Builder::new()
                    .name(format!("pipe-accept-{index}"))
                    .spawn(move || accept_loop(&shared, first, &sender))
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self { shared, accepted: Mutex::new(receiver), acceptors, path })
    }

    pub(super) fn accept(&self) -> io::Result<Stream> {
        let accepted = self.accepted.lock().unwrap_or_else(PoisonError::into_inner);
        let instance = accepted.recv().map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "the pipe listener has stopped")
        })??;
        Ok(Stream { pipe: File::from(instance) })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.shared.closing.store(true, Ordering::Release);
        // Each acceptor is blocked waiting for a client. Connect and hang up until all of
        // them have woken, seen the flag and closed their instance, which frees the name.
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.acceptors.iter().any(|acceptor| !acceptor.is_finished())
            && Instant::now() < deadline
        {
            drop(OpenOptions::new().read(true).write(true).open(&self.path));
            thread::yield_now();
        }
        for acceptor in self.acceptors.drain(..) {
            if acceptor.is_finished() {
                let _ = acceptor.join();
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct Stream {
    pipe: File,
}

impl Stream {
    pub(super) fn connect(endpoint: &Endpoint) -> io::Result<Self> {
        let path = pipe_path(endpoint)?;
        let wide_path = wide(&path);
        let mut attempts = 0;
        let pipe = loop {
            // SECURITY_IDENTIFICATION: the server may learn who connected, and may not act
            // as that user.
            let opened = OpenOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(&path);
            match opened {
                Ok(pipe) => break pipe,
                Err(error)
                    if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && attempts < 5 =>
                {
                    attempts += 1;
                    // SAFETY: the name is NUL-terminated. The result does not matter: the
                    // next attempt reports what happened.
                    unsafe { WaitNamedPipeW(wide_path.as_ptr(), 2_000) };
                }
                Err(error) => return Err(error),
            }
        };
        ensure_owned_by_current_user(&pipe)?;
        Ok(Self { pipe })
    }

    pub(super) fn peer(&self) -> io::Result<Peer> {
        Peer::of_named_pipe(self.pipe.as_handle())
    }

    pub(super) fn peer_has_hung_up(&self) -> bool {
        let mut available = 0_u32;
        // SAFETY: the handle is an open pipe; no data is copied out, only the count of
        // waiting bytes is written.
        let ok = unsafe {
            PeekNamedPipe(
                self.pipe.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &raw mut available,
                ptr::null_mut(),
            )
        };
        ok == 0
            && matches!(
                io::Error::last_os_error().raw_os_error().map(i32::cast_unsigned),
                Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
            )
    }
}

/// Refuses a pipe created by anyone but the current user.
fn ensure_owned_by_current_user(pipe: &File) -> io::Result<()> {
    let mut owner: PSID = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the handle is open with READ_CONTROL (part of generic read); `owner` and
    // `descriptor` are writable slots, and the unused outputs are null.
    let status = unsafe {
        GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        let error = io::Error::from_raw_os_error(status.cast_signed());
        return Err(io::Error::new(
            error.kind(),
            format!("(GetSecurityInfo): expected the pipe's owner | received: {error}"),
        ));
    }
    // `owner` points into the descriptor, which stays allocated until the end of scope.
    let _free = LocalAllocation(descriptor);
    let user = CurrentUser::query()?;
    // SAFETY: both SIDs are valid: one inside the live descriptor, one inside `user`.
    if unsafe { EqualSid(owner, user.sid()) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "(pipe owner): expected the current user | received: another account",
        ));
    }
    Ok(())
}

impl Read for Stream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.pipe.read(buffer) {
            // The other end closed: that is end of stream, as on a socket.
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(0),
            other => other,
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.pipe.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Written bytes are already in the pipe. FlushFileBuffers would block until the
        // other end has read them, which a reply to a slow client must not do.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::tests::unique_endpoint;

    #[test]
    fn current_user_sid_is_an_account_sid() {
        let sid = CurrentUser::query().unwrap().sid_string().unwrap();
        assert!(sid.starts_with("S-1-"), "(sid): expected S-1-... | received: {sid}");
    }

    #[test]
    fn pipe_created_without_the_owner_rule_is_still_ours_and_passes_the_check() {
        // The listener's pipe names the user as owner; the connecting side accepts it.
        let endpoint = unique_endpoint("owner");
        let listener = Listener::bind(&endpoint).unwrap();
        let client = Stream::connect(&endpoint).unwrap();
        ensure_owned_by_current_user(&client.pipe).unwrap();
        drop(listener.accept().unwrap());
    }

    #[test]
    fn name_taken_by_a_foreign_pipe_is_reported_as_in_use() {
        // A pipe created outside the listener, as a squatter would.
        let endpoint = unique_endpoint("squat");
        let path = pipe_path(&endpoint).unwrap();
        let sid = CurrentUser::query().unwrap().sid_string().unwrap();
        let squatter = Shared {
            path: wide(&path),
            security: wide(&format!("D:P(A;;GA;;;{sid})")),
            closing: AtomicBool::new(false),
        };
        let _instance = squatter.create_instance(true).unwrap();
        assert_eq!(Listener::bind(&endpoint).unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    #[test]
    fn wide_strings_end_in_nul() {
        assert_eq!(wide("ab"), [97, 98, 0]);
    }
}
