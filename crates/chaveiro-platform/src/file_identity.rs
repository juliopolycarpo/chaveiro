// SPDX-License-Identifier: GPL-3.0-or-later

//! Which file an open handle is, apart from its path, size and times.
//!
//! A file replaced by a rename can have the size and the modification time of the one it
//! replaced, as a copy that keeps times does. The file's identity differs: a device and an
//! inode on Unix, a volume serial number and a file index on Windows.

use std::fs::File;
use std::io;

/// What names a file on its volume. Two open files with the same identity are the same
/// file; after a replacement by rename the path has a different one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    volume: u64,
    file: u64,
}

/// The identity of the file `file` is open on.
///
/// # Errors
///
/// What the system says when it cannot read the file's information.
pub fn identity_of(file: &File) -> io::Result<FileIdentity> {
    imp::identity_of(file)
}

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::unix::fs::MetadataExt;

    use super::FileIdentity;

    pub(super) fn identity_of(file: &File) -> io::Result<FileIdentity> {
        let metadata = file.metadata()?;
        Ok(FileIdentity { volume: metadata.dev(), file: metadata.ino() })
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    use super::FileIdentity;
    use crate::win32::last_error;

    pub(super) fn identity_of(file: &File) -> io::Result<FileIdentity> {
        let mut information = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        // SAFETY: the handle belongs to `file`, which is open for the whole call, and
        // `information` is a writable structure of the size the call expects.
        let read = unsafe {
            GetFileInformationByHandle(file.as_raw_handle() as HANDLE, information.as_mut_ptr())
        };
        if read == 0 {
            return Err(last_error("GetFileInformationByHandle"));
        }
        // SAFETY: the call succeeded, so it filled the structure in.
        let information = unsafe { information.assume_init() };
        Ok(FileIdentity {
            volume: u64::from(information.dwVolumeSerialNumber),
            file: (u64::from(information.nFileIndexHigh) << 32)
                | u64::from(information.nFileIndexLow),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests: a failure names the file")]
mod tests {
    use std::fs;

    use super::identity_of;

    #[test]
    fn a_file_has_one_identity_and_a_replacement_by_rename_another() {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-test-file-identity-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let target = directory.join("target");
        let replacement = directory.join("replacement");
        fs::write(&target, b"same size").unwrap();
        fs::write(&replacement, b"same size").unwrap();

        let before = identity_of(&fs::File::open(&target).unwrap()).unwrap();
        let again = identity_of(&fs::File::open(&target).unwrap()).unwrap();
        // The replacement is open while the rename happens, so its file index cannot be
        // given to a new file in the meantime.
        let held = fs::File::open(&replacement).unwrap();
        fs::rename(&replacement, &target).unwrap();
        let after = identity_of(&fs::File::open(&target).unwrap()).unwrap();
        let moved = identity_of(&held).unwrap();

        assert_eq!(before, again, "(identity of one file twice): expected equal");
        assert_ne!(before, after, "(identity after a rename over it): expected another file");
        assert_eq!(after, moved, "(identity of the renamed file): expected the open file's");
        fs::remove_dir_all(&directory).unwrap();
    }
}
