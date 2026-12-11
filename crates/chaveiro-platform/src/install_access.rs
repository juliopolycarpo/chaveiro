// SPDX-License-Identifier: GPL-3.0-or-later

//! What the user's own programs can do to a file or a directory: write it, and read it.
//!
//! The agent starts `chaveiro-prompt` and `chaveiro-gui` from beside its executable. A
//! directory or a program that the user's programs can write is one that they can swap, and
//! a program they can read is one they can attach to before it hardens itself (Linux; see
//! `docs/security.md`). The answers here are the system's own, asked as the process that
//! asks: the one the user's other programs share. They come from the operating system's
//! access check for the process, on Unix by `faccessat` with the effective identity, on
//! Windows by opening the object for the access, which checks the access list against the
//! process's token without writing anything.

use std::io;
use std::path::Path;

/// Whether this process, and so the user's other programs, can write `path`: change the
/// content of a file, or add and remove the entries of a directory.
///
/// # Errors
///
/// The error of the check, such as `NotFound` for a path that is not there.
pub fn user_can_write(path: &Path) -> io::Result<bool> {
    imp::can(path, imp::Access::Write)
}

/// Whether this process, and so the user's other programs, can read `path`.
///
/// # Errors
///
/// The error of the check, such as `NotFound` for a path that is not there.
pub fn user_can_read(path: &Path) -> io::Result<bool> {
    imp::can(path, imp::Access::Read)
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod imp {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    #[derive(Clone, Copy)]
    pub(super) enum Access {
        Read,
        Write,
    }

    pub(super) fn can(path: &Path, access: Access) -> io::Result<bool> {
        let text = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "(path {}): expected one without a NUL byte | received: one",
                    path.display()
                ),
            )
        })?;
        let mode = match access {
            Access::Read => libc::R_OK,
            Access::Write => libc::W_OK,
        };
        // SAFETY: `text` is a NUL-terminated string that outlives the call, and the call
        // only reads it. The effective identity is what the access check of the kernel
        // uses for what this process does; the real one would differ in a setuid program.
        let result =
            unsafe { libc::faccessat(libc::AT_FDCWD, text.as_ptr(), mode, libc::AT_EACCESS) };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        // A refusal of the access is the answer. A read-only file system refuses a write
        // with its own error, and that is also "no".
        match error.raw_os_error() {
            Some(libc::EACCES | libc::EROFS | libc::EPERM | libc::ETXTBSY) => Ok(false),
            _ => Err(error),
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::io;
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_DATA, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, OPEN_EXISTING,
    };

    use crate::win32::{last_error, wide};

    #[derive(Clone, Copy)]
    pub(super) enum Access {
        Read,
        Write,
    }

    pub(super) fn can(path: &Path, access: Access) -> io::Result<bool> {
        let name = wide(&path.to_string_lossy());
        // `FILE_WRITE_DATA` is the right to change a file's content and, on a directory,
        // to add a file to it; `FILE_READ_DATA` the right to read the file or list the
        // directory. Backup semantics let the call open a directory.
        let wanted = match access {
            Access::Read => FILE_READ_DATA,
            Access::Write => FILE_WRITE_DATA,
        };
        // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call, and the
        // other arguments are plain values or null, which the call allows.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                wanted,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            // SAFETY: the call returned a handle that nothing else owns; dropping it closes it.
            drop(unsafe { OwnedHandle::from_raw_handle(handle) });
            return Ok(true);
        }
        // Read the code before `last_error` wraps it: the wrapped error keeps no code.
        let code = io::Error::last_os_error().raw_os_error().map(i32::cast_unsigned);
        match code {
            Some(ERROR_ACCESS_DENIED) => Ok(false),
            // The access list granted the access; another program has the file open in a
            // way that shares no write, as a program does that is running.
            Some(ERROR_SHARING_VIOLATION) => Ok(true),
            _ => Err(last_error("CreateFileW")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the file")]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    struct Sandbox(PathBuf);

    impl Sandbox {
        fn new(name: &str) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-test-install-access-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            Self(directory)
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            // A directory a test made unwritable must be writable again to be removed.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_file_and_a_directory_of_this_process_can_be_written_and_read() {
        let sandbox = Sandbox::new("own");
        let file = sandbox.0.join("file");
        fs::write(&file, b"content").unwrap();
        for path in [&file, &sandbox.0] {
            assert!(
                user_can_write(path).unwrap(),
                "(own {}): expected write access",
                path.display()
            );
            assert!(user_can_read(path).unwrap(), "(own {}): expected read access", path.display());
        }
    }

    #[test]
    fn a_missing_path_is_an_error_and_not_a_refusal() {
        let sandbox = Sandbox::new("missing");
        let error = user_can_write(&sandbox.0.join("absent")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "(missing path): received {error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_mode_without_write_or_read_says_no() {
        use std::os::unix::fs::PermissionsExt;

        let sandbox = Sandbox::new("modes");
        let file = sandbox.0.join("file");
        fs::write(&file, b"content").unwrap();
        // Executable and nothing else, the install a root-owned `0711` helper has for the
        // user, here on a file the user owns: the owner bits decide.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o100)).unwrap();
        fs::set_permissions(&sandbox.0, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::File::open(&file).is_ok() {
            // The account can read and write whatever the mode says, as root can.
            return;
        }
        assert!(!user_can_write(&file).unwrap(), "(mode 0100): expected no write access");
        assert!(!user_can_read(&file).unwrap(), "(mode 0100): expected no read access");
        assert!(!user_can_write(&sandbox.0).unwrap(), "(directory 0500): expected no write access");
        assert!(user_can_read(&sandbox.0).unwrap(), "(directory 0500): expected read access");
    }

    #[cfg(windows)]
    #[test]
    fn an_access_list_that_denies_write_says_no() {
        let sandbox = Sandbox::new("acl");
        let file = sandbox.0.join("file");
        fs::write(&file, b"content").unwrap();
        // Everyone is denied the write of data on this file: a deny entry holds for an
        // elevated administrator too, which the CI account is.
        let denied = std::process::Command::new("icacls")
            .arg(&file)
            .args(["/deny", "*S-1-1-0:(WD)"])
            .output()
            .unwrap();
        assert!(denied.status.success(), "(icacls): expected success | received: {denied:?}");
        assert!(!user_can_write(&file).unwrap(), "(deny write): expected no write access");
        assert!(user_can_read(&file).unwrap(), "(deny write): expected read access");
    }
}
