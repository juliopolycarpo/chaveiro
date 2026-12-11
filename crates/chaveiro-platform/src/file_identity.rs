// SPDX-License-Identifier: GPL-3.0-or-later

//! Which file an open handle is, apart from its path, size and times.
//!
//! A file replaced by a rename can have the size and the modification time of the one it
//! replaced, as a copy that keeps times does. The file's identity differs: a device and an
//! inode on Unix, a volume serial number and a file index on Windows.

use std::fs::{File, Metadata};
use std::io;
use std::time::SystemTime;

/// What an open file looked like at one moment: what changes when another program writes
/// it, and that a look at the handle gives without reading the content. The identity
/// catches a file replaced by a rename that has the size and the modification time of the
/// old one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    modified: Option<SystemTime>,
    length: u64,
    identity: Option<FileIdentity>,
}

impl FileStamp {
    /// The stamp of `file`, whose metadata is `metadata`. A system that cannot say when
    /// the file changed, or which file it is, leaves that part out of the comparison.
    #[must_use]
    pub fn of(file: &File, metadata: &Metadata) -> Self {
        Self {
            modified: metadata.modified().ok(),
            length: metadata.len(),
            identity: identity_of(file).ok(),
        }
    }

    /// The file's size in bytes.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// What differs between this stamp and `later`, in words: `file`, `size` and
    /// `modification time`. Empty when they are equal.
    #[must_use]
    pub fn differences(&self, later: &Self) -> Vec<&'static str> {
        let mut differences = Vec::new();
        if self.identity != later.identity {
            differences.push("file");
        }
        if self.length != later.length {
            differences.push("size");
        }
        if self.modified != later.modified {
            differences.push("modification time");
        }
        differences
    }
}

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

    use super::{FileStamp, identity_of};

    #[test]
    fn a_stamp_changes_with_the_content_and_with_a_replacement_of_the_same_size() {
        let directory =
            std::env::temp_dir().join(format!("chaveiro-test-file-stamp-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let target = directory.join("target");
        let stamp = || {
            let file = fs::File::open(&target).unwrap();
            FileStamp::of(&file, &file.metadata().unwrap())
        };
        fs::write(&target, b"same size").unwrap();
        let first = stamp();
        assert_eq!(first, stamp(), "(stamp of one file twice): expected equal");
        assert_eq!(first.length(), 9);

        fs::write(&target, b"longer than before").unwrap();
        let grown = stamp();
        assert_ne!(first, grown, "(stamp after a write): expected another");

        // A replacement that keeps the size and the time is still another file.
        let replacement = directory.join("replacement");
        fs::write(&replacement, b"longer than BEFORE").unwrap();
        let times = fs::File::open(&target).unwrap().metadata().unwrap().modified().unwrap();
        let held = fs::File::options().write(true).open(&replacement).unwrap();
        held.set_modified(times).unwrap();
        fs::rename(&replacement, &target).unwrap();
        let replaced = stamp();
        assert_eq!(replaced.length(), grown.length());
        assert_ne!(grown, replaced, "(stamp after a rename over it): expected another");
        drop(held);
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn differences_name_what_changed_between_two_stamps() {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-test-stamp-differences-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let target = directory.join("target");
        let stamp = || {
            let file = fs::File::open(&target).unwrap();
            FileStamp::of(&file, &file.metadata().unwrap())
        };
        fs::write(&target, b"same size").unwrap();
        let first = stamp();
        assert_eq!(first.differences(&stamp()), Vec::<&str>::new(), "(same file twice)");

        // A longer file under the same name, written in place: the size changes, and the
        // modification time moves unless the clock is too coarse to tell.
        fs::write(&target, b"a good deal longer").unwrap();
        let grown = first.differences(&stamp());
        assert!(grown.contains(&"size"), "(after a write): expected `size` | received: {grown:?}");
        assert!(!grown.contains(&"file"), "(after a write): the file is the same | {grown:?}");

        // A replacement by rename is another file even with the old size and time.
        let before = stamp();
        let replacement = directory.join("replacement");
        fs::write(&replacement, b"a good deal longer").unwrap();
        let held = fs::File::options().write(true).open(&replacement).unwrap();
        held.set_modified(fs::File::open(&target).unwrap().metadata().unwrap().modified().unwrap())
            .unwrap();
        fs::rename(&replacement, &target).unwrap();
        assert_eq!(
            before.differences(&stamp()),
            ["file"],
            "(after a rename over it): expected only the file to differ"
        );
        drop(held);
        fs::remove_dir_all(&directory).unwrap();
    }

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
