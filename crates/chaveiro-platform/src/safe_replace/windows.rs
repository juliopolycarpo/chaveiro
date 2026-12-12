// SPDX-License-Identifier: GPL-3.0-or-later

//! Putting a replacement file in place on Windows.

#![allow(unsafe_code)]

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::{fs, io, ptr};

use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;

use crate::win32::last_error;

/// Moves `from` to `to`, keeping the identity of a file already at `to`.
///
/// A plain rename would leave the new file with the access list it was born with, the
/// one its directory hands down, and drop a list the user set on the file itself. `ReplaceFileW` gives the new contents the old file's access list, attributes
/// and creation time. It fails without touching the old file when it cannot do that.
pub(crate) fn rename_into_place(from: &Path, to: &Path) -> io::Result<()> {
    if !to.try_exists()? {
        return fs::rename(from, to);
    }
    let replaced = wide_path(to);
    let replacement = wide_path(from);
    // SAFETY: both paths are NUL-terminated and outlive the call; no backup file is
    // asked for, and the two reserved pointers must be null.
    let replaced_it = unsafe {
        ReplaceFileW(
            replaced.as_ptr(),
            replacement.as_ptr(),
            ptr::null(),
            0,
            ptr::null(),
            ptr::null(),
        )
    };
    if replaced_it == 0 { Err(last_error("ReplaceFileW")) } else { Ok(()) }
}

/// `path` as the NUL-terminated UTF-16 the system takes.
fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

    use super::super::{SystemSteps, replace_file};
    use super::*;
    use crate::config_file::ConfigFile;
    use crate::credentials::file::tests::ScratchDirectory;
    use crate::win32::{CurrentUser, LocalAllocation, from_wide_nul};

    /// The access list of the file at `path`, as SDDL.
    fn access_list_of(path: &Path) -> String {
        let name = wide_path(path);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the path is NUL-terminated; the unused outputs are null.
        let status = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        assert_eq!(
            status, 0,
            "(GetNamedSecurityInfoW): expected ERROR_SUCCESS | received: {status}"
        );
        let _free_descriptor = LocalAllocation(descriptor);
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the descriptor is valid and `text` is a writable slot.
        let converted = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &raw mut text,
                ptr::null_mut(),
            )
        };
        assert_ne!(
            converted,
            0,
            "(access list as text): expected success | received: {}",
            io::Error::last_os_error()
        );
        let _free_text = LocalAllocation(text.cast());
        // SAFETY: the call succeeded, so `text` is a NUL-terminated string.
        unsafe { from_wide_nul(text) }
    }

    /// Gives the file at `path` an access list of its own: this user only, nothing
    /// handed down from the directory.
    fn restrict_to_current_user(path: &Path) {
        let user = CurrentUser::query().unwrap().sid_string().unwrap();
        let status = Command::new("icacls")
            .arg(path)
            .arg("/inheritance:r")
            .arg("/grant:r")
            .arg(format!("*{user}:(F)"))
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "(icacls): expected success | received: {}",
            String::from_utf8_lossy(&status.stdout)
        );
    }

    #[test]
    fn a_replacement_keeps_the_access_list_of_the_old_file() {
        let scratch = ScratchDirectory::new("config-access-list");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("config.toml");
        fs::write(&path, "# old\n").unwrap();
        let inherited = access_list_of(&path);
        restrict_to_current_user(&path);
        let restricted = access_list_of(&path);
        assert_ne!(
            restricted, inherited,
            "(setup): expected an access list unlike the directory's"
        );

        ConfigFile::new(&path).replace("# new\n").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "# new\n");
        assert_eq!(
            access_list_of(&path),
            restricted,
            "(access list after replace): expected the old file's own list"
        );
    }

    #[test]
    fn a_replaced_file_keeps_the_access_list_it_had_before() {
        let scratch = ScratchDirectory::new("replace-access-list");
        fs::create_dir_all(scratch.path()).unwrap();
        let path = scratch.path().join("vault.kdbx");
        fs::write(&path, b"old").unwrap();
        restrict_to_current_user(&path);
        let restricted = access_list_of(&path);

        replace_file(&path, b"new", &SystemSteps::new(), &mut |_| Ok(())).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            access_list_of(&path),
            restricted,
            "(access list after replace_file): expected the old file's own list"
        );
    }

    #[test]
    fn a_file_that_is_not_there_yet_is_moved_into_place() {
        let scratch = ScratchDirectory::new("config-rename-new");
        fs::create_dir_all(scratch.path()).unwrap();
        let from = scratch.path().join("new.tmp");
        let to = scratch.path().join("config.toml");
        fs::write(&from, "# new\n").unwrap();

        rename_into_place(&from, &to).unwrap();

        assert_eq!(fs::read_to_string(&to).unwrap(), "# new\n");
        assert!(!from.exists(), "(temporary file): expected it moved away");
    }

    #[test]
    fn a_missing_replacement_fails_and_names_the_call() {
        let scratch = ScratchDirectory::new("config-rename-missing");
        fs::create_dir_all(scratch.path()).unwrap();
        let to = scratch.path().join("config.toml");
        fs::write(&to, "# old\n").unwrap();

        let error = rename_into_place(&scratch.path().join("absent.tmp"), &to).unwrap_err();

        assert!(error.to_string().contains("ReplaceFileW"), "received: {error}");
        assert_eq!(fs::read_to_string(&to).unwrap(), "# old\n");
    }
}
