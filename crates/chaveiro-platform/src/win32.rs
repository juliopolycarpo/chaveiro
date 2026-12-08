// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows helpers the pipe, memory and credential modules share: wide strings, error
//! messages, local-heap buffers and the SID of the current user.

#![allow(unsafe_code)]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PSECURITY_DESCRIPTOR, PSID, SetKernelObjectSecurity, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// `text` as a NUL-terminated UTF-16 string.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The last OS error, prefixed with the call that failed.
pub(crate) fn last_error(call: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("({call}): expected success | received: {error}"))
}

/// A buffer from the system's local heap, freed on drop.
pub(crate) struct LocalAllocation(pub(crate) *mut core::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a system call documented to allocate with
        // `LocalAlloc`, and is freed exactly once.
        unsafe { LocalFree(self.0) };
    }
}

/// Reads a NUL-terminated UTF-16 string the system returned.
///
/// # Safety
///
/// `text` must point to a readable, NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_wide_nul(text: *const u16) -> String {
    let mut length = 0;
    loop {
        // SAFETY: the caller promised a NUL-terminated string and the loop stops at the
        // NUL, so the offset stays inside it.
        let unit = unsafe { text.add(length) };
        // SAFETY: `unit` points at a code unit of that string or at its NUL.
        if unsafe { *unit } == 0 {
            break;
        }
        length += 1;
    }
    // SAFETY: `length` code units before the NUL were just read from this string.
    let units = unsafe { std::slice::from_raw_parts(text, length) };
    String::from_utf16_lossy(units)
}

/// The user this process runs as: the `TOKEN_USER` structure with the SID it points into.
pub(crate) struct CurrentUser {
    // u64 elements give the alignment `TOKEN_USER` needs. 128 bytes hold the structure
    // and the largest possible SID (68 bytes).
    //
    // On the heap, because the structure points into itself: its `User.Sid` is the
    // address of the SID a few bytes further on. A buffer held in place would move with
    // the value, on the return from `query` already, and leave that pointer behind.
    buffer: Box<[u64; 16]>,
}

impl CurrentUser {
    pub(crate) fn query() -> io::Result<Self> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: the pseudo handle of the current process is always valid.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: `token` is a writable handle slot.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        // SAFETY: `OpenProcessToken` succeeded, so `token` is an open handle this code owns.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };

        let mut user = Self { buffer: Box::new([0; 16]) };
        let mut written = 0_u32;
        // SAFETY: the buffer is writable for the length passed and aligned for TOKEN_USER.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.buffer.as_mut_ptr().cast(),
                size_of_val(&*user.buffer) as u32,
                &raw mut written,
            )
        };
        if ok == 0 {
            return Err(last_error("GetTokenInformation(TokenUser)"));
        }
        Ok(user)
    }

    pub(crate) fn sid(&self) -> PSID {
        // SAFETY: `query` filled the buffer with a TOKEN_USER, for which it is aligned.
        unsafe { (*self.buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// The SID in its `S-1-5-21-...` form.
    pub(crate) fn sid_string(&self) -> io::Result<String> {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the SID is valid while `self` lives, and `text` is a writable slot.
        if unsafe { ConvertSidToStringSidW(self.sid(), &raw mut text) } == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let _free = LocalAllocation(text.cast());
        // SAFETY: the call succeeded, so `text` is a NUL-terminated string it allocated.
        Ok(unsafe { from_wide_nul(text) })
    }
}

/// A security descriptor the system parsed from SDDL, freed on drop.
pub(crate) struct SecurityDescriptor(LocalAllocation);

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated and `descriptor` is a writable slot.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("ConvertStringSecurityDescriptorToSecurityDescriptorW"));
        }
        Ok(Self(LocalAllocation(descriptor)))
    }

    /// The descriptor itself, valid while `self` lives.
    pub(crate) fn as_raw(&self) -> PSECURITY_DESCRIPTOR {
        self.0.0
    }

    /// The access list inside the descriptor, valid while `self` lives.
    pub(crate) fn dacl(&self) -> io::Result<*mut ACL> {
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: the descriptor is valid and every output is a writable slot.
        let ok = unsafe {
            GetSecurityDescriptorDacl(self.0.0, &raw mut present, &raw mut dacl, &raw mut defaulted)
        };
        if ok == 0 {
            return Err(last_error("GetSecurityDescriptorDacl"));
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::other(
                "(security descriptor): expected an access list | received: none",
            ));
        }
        Ok(dacl)
    }

    /// Replaces the access list of `object`, which must be open with WRITE_DAC.
    pub(crate) fn apply(&self, what: &str, object: HANDLE) -> io::Result<()> {
        // SAFETY: `object` is open with WRITE_DAC and the descriptor is valid.
        if unsafe { SetKernelObjectSecurity(object, DACL_SECURITY_INFORMATION, self.0.0) } == 0 {
            return Err(last_error(&format!("SetKernelObjectSecurity({what})")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_sid_is_an_account_sid() {
        let sid = CurrentUser::query().unwrap().sid_string().unwrap();
        assert!(sid.starts_with("S-1-"), "(sid): expected S-1-... | received: {sid}");
    }

    #[test]
    fn current_user_sid_survives_the_value_moving() {
        let user = CurrentUser::query().unwrap();
        let expected = user.sid_string().unwrap();
        // Moved to the heap and on into a vector, with the first place overwritten: the
        // SID pointer must follow, not stay behind in memory that now holds something else.
        let moved = Box::new(user);
        let mut held = vec![*moved];
        held.reserve(64);
        let sid = held[0].sid();
        let buffer = held[0].buffer.as_ptr_range();
        assert!(
            buffer.contains(&sid.cast_const().cast()),
            "(SID pointer): expected it inside the buffer {buffer:?} | received: {sid:?}"
        );
        assert_eq!(held[0].sid_string().unwrap(), expected);
    }

    #[test]
    fn wide_strings_end_in_nul_and_read_back() {
        let text = wide("ab");
        assert_eq!(text, [97, 98, 0]);
        // SAFETY: `text` is NUL-terminated and lives across the call.
        assert_eq!(unsafe { from_wide_nul(text.as_ptr()) }, "ab");
    }
}
