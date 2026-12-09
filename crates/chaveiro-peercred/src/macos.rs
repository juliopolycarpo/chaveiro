// SPDX-License-Identifier: MIT OR Apache-2.0

//! macOS: `getpeereid`, `LOCAL_PEERPID` and `proc_pidinfo`.
//!
//! macOS has no pidfd, so a [`Peer`] is pinned by the start time of its process, read when it
//! is identified, and every later read must find the same start time. The kernel also offers
//! the peer's audit token (`LOCAL_PEERTOKEN`), whose pid-version changes when a PID is
//! reused; compared with the live token of that PID (`task_name_for_pid`, then
//! `task_info(TASK_AUDIT_TOKEN)`), it would close the window below. It is not used yet.
//!
//! What stays open: a peer that exits and whose PID is reused between its `connect` and the
//! first read here is pinned as the new process. The window is the time a connection waits
//! in the listener's queue; the same window exists on Linux before 6.5.

#![allow(unsafe_code)]

use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::ptr;

use crate::{Peer, ProcessInfo, proc_args};

/// What ties a [`Peer`] to one process rather than to a PID.
#[derive(Debug)]
pub(crate) struct Pin {
    /// Start time of the peer in microseconds since the epoch, read while it was known to be
    /// the peer. `None` means the peer had exited by the time it was identified.
    start_time: Option<u64>,
}

pub(crate) fn peer_of_unix_stream(stream: &UnixStream) -> io::Result<Peer> {
    let (user_id, group_id) = peer_ids(stream.as_fd())?;
    let process_id = peer_process_id(stream.as_fd())?;
    Ok(Peer {
        process_id,
        user_id: Some(user_id),
        group_id: Some(group_id),
        pin: pin_peer(process_id),
    })
}

fn pin_peer(process_id: u32) -> Pin {
    Pin { start_time: read_bsd_info(process_id).ok().and_then(running_start_time) }
}

/// The start time of a process that is running; a zombie has no identity worth pinning.
fn running_start_time(info: libc::proc_bsdinfo) -> Option<u64> {
    (info.pbi_status != libc::SZOMB).then(|| start_time_of(&info))
}

fn start_time_of(info: &libc::proc_bsdinfo) -> u64 {
    info.pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(info.pbi_start_tvusec)
}

pub(crate) fn is_alive(pin: &Pin, process_id: u32) -> bool {
    let Some(start_time) = pin.start_time else {
        return false;
    };
    read_bsd_info(process_id).ok().and_then(running_start_time) == Some(start_time)
}

pub(crate) fn describe_pinned(pin: &Pin, process_id: u32) -> io::Result<ProcessInfo> {
    let Some(expected_start) = pin.start_time else {
        return Err(peer_exited(process_id));
    };
    if !is_alive(pin, process_id) {
        return Err(peer_exited(process_id));
    }
    let info = describe(process_id)?;
    if info.start_time != Some(expected_start) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(peer process): expected PID {process_id} started at {expected_start} us | \
                 received: a process started at {} us (the PID was reused)",
                info.start_time.map_or_else(|| "unknown".to_owned(), |time| time.to_string())
            ),
        ));
    }
    // Without a pidfd the start time is read again: a PID that changed hands during the
    // reads above shows as another start time.
    if !is_alive(pin, process_id) {
        return Err(peer_exited(process_id));
    }
    Ok(info)
}

pub(crate) fn describe(process_id: u32) -> io::Result<ProcessInfo> {
    let info = read_bsd_info(process_id)?;
    let executable = read_executable(process_id);
    let command_line = read_command_line(process_id);
    // Reading again catches a PID that was reused between the reads.
    let confirmation = read_bsd_info(process_id)?;
    if start_time_of(&confirmation) != start_time_of(&info) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "(proc_pidinfo): expected PID {process_id} to keep start time {} while it was \
                 read | received: start time {}",
                start_time_of(&info),
                start_time_of(&confirmation)
            ),
        ));
    }
    let name = executable
        .as_deref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| kernel_name(&info));
    // SAFETY: `getsid` takes a PID and touches no memory; it fails (-1) for a process of
    // another user, which leaves the field empty.
    let session = pid_of(process_id).map(|pid| unsafe { libc::getsid(pid) });
    Ok(ProcessInfo {
        process_id,
        parent_process_id: Some(info.pbi_ppid).filter(|&id| id != 0),
        name,
        executable,
        command_line,
        start_time: Some(start_time_of(&info)),
        process_group_id: Some(info.pbi_pgid),
        session_id: session.ok().and_then(|session| u32::try_from(session).ok()),
    })
}

/// The name the kernel keeps: `pbi_name` (32 bytes) when set, else `pbi_comm` (16 bytes).
fn kernel_name(info: &libc::proc_bsdinfo) -> String {
    let name = c_chars_to_string(&info.pbi_name);
    if name.is_empty() { c_chars_to_string(&info.pbi_comm) } else { name }
}

fn c_chars_to_string(chars: &[libc::c_char]) -> String {
    let bytes: Vec<u8> =
        chars.iter().take_while(|&&byte| byte != 0).map(|&byte| byte.cast_unsigned()).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn pid_of(process_id: u32) -> io::Result<libc::pid_t> {
    libc::pid_t::try_from(process_id).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("(process id): expected one a pid_t holds | received: {process_id}"),
        )
    })
}

fn read_bsd_info(process_id: u32) -> io::Result<libc::proc_bsdinfo> {
    let pid = pid_of(process_id)?;
    // SAFETY: `proc_bsdinfo` is plain integers and character arrays, for which all zeroes is
    // a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = c_int::try_from(size_of::<libc::proc_bsdinfo>())
        .map_err(|_| io::Error::other("(proc_bsdinfo): expected a size an int holds"))?;
    // SAFETY: `info` is writable for `size` bytes, which is what PROC_PIDTBSDINFO fills at
    // most; the call keeps no pointer.
    let written =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    if written == size {
        return Ok(info);
    }
    // 0 is the failure value; the call sets errno only then.
    let error = io::Error::last_os_error();
    let (kind, received) = if written <= 0 {
        let kind = if error.raw_os_error() == Some(libc::ESRCH) {
            io::ErrorKind::NotFound
        } else {
            error.kind()
        };
        (kind, error.to_string())
    } else {
        (io::ErrorKind::InvalidData, format!("{written} bytes"))
    };
    Err(io::Error::new(
        kind,
        format!(
            "(proc_pidinfo PROC_PIDTBSDINFO of PID {process_id}): expected {size} bytes | \
             received: {received}"
        ),
    ))
}

/// The executable's path. Another user's process refuses it; the caller then has the name.
fn read_executable(process_id: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let pid = pid_of(process_id).ok()?;
    let mut buffer = vec![0u8; usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).ok()?];
    // SAFETY: `buffer` is writable for the length given, which `proc_pidpath` does not
    // exceed.
    let length = unsafe {
        libc::proc_pidpath(
            pid,
            buffer.as_mut_ptr().cast::<c_void>(),
            u32::try_from(buffer.len()).ok()?,
        )
    };
    let length = usize::try_from(length).ok().filter(|&length| length > 0)?;
    buffer.truncate(length);
    Some(PathBuf::from(std::ffi::OsString::from_vec(buffer)))
}

fn read_command_line(process_id: u32) -> Option<Vec<String>> {
    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_of(process_id).ok()?];
    let name_length = libc::c_uint::try_from(name.len()).ok()?;
    let mut size: libc::size_t = 0;
    // SAFETY: `name` holds three ints as the length says; a null `oldp` asks only for the
    // size, which goes to `size`.
    let sized = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            name_length,
            ptr::null_mut(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if sized != 0 {
        return None;
    }
    let mut buffer = vec![0u8; size];
    // SAFETY: `buffer` is writable for `size` bytes, and `size` is updated to the bytes
    // written.
    let read = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            name_length,
            buffer.as_mut_ptr().cast::<c_void>(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if read != 0 {
        return None;
    }
    buffer.truncate(size);
    proc_args::parse(&buffer)
}

fn peer_exited(process_id: u32) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("(peer process): expected PID {process_id} to be running | received: exited"),
    )
}

/// Effective UID and GID of the peer when it connected.
fn peer_ids(socket: BorrowedFd<'_>) -> io::Result<(u32, u32)> {
    let mut user_id: libc::uid_t = 0;
    let mut group_id: libc::gid_t = 0;
    // SAFETY: both outputs are writable and live for the call; the fd is borrowed for it.
    let result =
        unsafe { libc::getpeereid(socket.as_raw_fd(), &raw mut user_id, &raw mut group_id) };
    if result != 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("(getpeereid): expected credentials of a connected peer | received: {error}"),
        ));
    }
    Ok((user_id, group_id))
}

/// The PID of the peer when it connected, from `LOCAL_PEERPID`.
fn peer_process_id(socket: BorrowedFd<'_>) -> io::Result<u32> {
    let mut pid: libc::pid_t = 0;
    let mut length = libc::socklen_t::try_from(size_of::<libc::pid_t>()).unwrap_or(4);
    // SAFETY: `pid` is a writable pid_t and `length` holds its size, which is what
    // LOCAL_PEERPID fills; the fd is borrowed for the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("(LOCAL_PEERPID): expected the PID of a connected peer | received: {error}"),
        ));
    }
    u32::try_from(pid).ok().filter(|&id| id != 0).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("(LOCAL_PEERPID): expected a positive PID | received: {pid}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{self, ConnectedChild};
    use std::fs;
    use std::os::unix::net::UnixListener;

    #[test]
    fn socket_pair_peer_is_this_process() {
        let (server_end, _client_end) = UnixStream::pair().unwrap();
        let peer = Peer::of_unix_stream(&server_end).unwrap();
        assert_eq!(peer.process_id(), std::process::id());
        // SAFETY: geteuid has no preconditions and cannot fail.
        assert_eq!(peer.user_id(), Some(unsafe { libc::geteuid() }));
        // SAFETY: getegid has no preconditions and cannot fail.
        assert_eq!(peer.group_id(), Some(unsafe { libc::getegid() }));
        assert!(peer.pin.start_time.is_some(), "expected a pinned start time | received: none");
        assert!(peer.is_alive());

        let info = peer.process().unwrap();
        assert_eq!(info.process_id, std::process::id());
        assert_eq!(info.name, test_support::current_executable_name());
        // The path may differ in symlinks (/var is /private/var), so compare the file name.
        assert_eq!(
            info.executable.as_deref().and_then(|path| path.file_name()),
            std::env::current_exe().unwrap().file_name()
        );
    }

    #[test]
    fn child_peer_is_the_child_and_is_not_described_after_it_dies() {
        if let Some(socket_path) = test_support::child_target() {
            let _connection = UnixStream::connect(socket_path).unwrap();
            test_support::hold_connection_until_stdin_closes();
            return;
        }
        let socket_path = std::env::temp_dir().join(test_support::unique_name("sock"));
        let listener = UnixListener::bind(&socket_path).unwrap();
        let mut child = ConnectedChild::spawn(
            "macos::tests::child_peer_is_the_child_and_is_not_described_after_it_dies",
            socket_path.to_str().unwrap(),
        );
        let (server_end, _) = listener.accept().unwrap();
        fs::remove_file(&socket_path).unwrap();

        let peer = Peer::of_unix_stream(&server_end).unwrap();
        assert_eq!(peer.process_id(), child.id());
        assert!(peer.is_alive());

        let info = peer.process().unwrap();
        assert_eq!(info.parent_process_id, Some(std::process::id()));
        assert_eq!(info.name, test_support::current_executable_name());
        let parents = info.ancestors(1);
        assert_eq!(parents.len(), 1);
        assert_eq!(parents[0].process_id, std::process::id());

        child.kill_and_reap();
        assert!(!peer.is_alive(), "(peer): expected a dead peer | received: alive");
        let error = peer.process().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    }

    #[test]
    fn a_pin_with_another_start_time_is_a_reused_pid() {
        let process_id = std::process::id();
        let pin = pin_peer(process_id);
        let start_time = pin.start_time.unwrap();
        assert!(is_alive(&pin, process_id));
        assert_eq!(describe_pinned(&pin, process_id).unwrap().process_id, process_id);

        let other_process = Pin { start_time: Some(start_time + 1) };
        assert!(!is_alive(&other_process, process_id));
        let error = describe_pinned(&other_process, process_id).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            error.to_string(),
            format!("(peer process): expected PID {process_id} to be running | received: exited")
        );
    }

    #[test]
    fn a_peer_that_was_gone_when_identified_is_dead_and_undescribed() {
        let pin = Pin { start_time: None };
        assert!(!is_alive(&pin, std::process::id()));
        let error = describe_pinned(&pin, std::process::id()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn the_pin_of_a_pid_nobody_holds_is_empty() {
        // Above the kernel's PID limit (99999), so no process has it.
        assert!(pin_peer(2_000_000_000).start_time.is_none());
    }

    #[test]
    fn a_pid_a_pid_t_cannot_hold_is_refused_by_name() {
        let error = read_bsd_info(u32::MAX).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains(&u32::MAX.to_string()), "received: {error}");
    }

    #[test]
    fn this_process_has_a_command_line_a_session_and_a_start_time() {
        let info = describe(std::process::id()).unwrap();
        let arguments = info.command_line.unwrap();
        assert!(!arguments.is_empty(), "(command line): expected arguments | received: none");
        assert!(info.session_id.is_some(), "expected a session | received: none");
        assert!(info.start_time.is_some_and(|time| time > 0));
    }

    #[test]
    fn kernel_name_prefers_the_long_name_and_falls_back_to_the_short_one() {
        // SAFETY: plain integers and arrays; all zeroes is valid.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        for (slot, byte) in info.pbi_comm.iter_mut().zip(b"short") {
            *slot = byte.cast_signed();
        }
        assert_eq!(kernel_name(&info), "short");
        for (slot, byte) in info.pbi_name.iter_mut().zip(b"the long name") {
            *slot = byte.cast_signed();
        }
        assert_eq!(kernel_name(&info), "the long name");
    }
}
