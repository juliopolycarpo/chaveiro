// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: generic credentials in Credential Manager.

#![allow(unsafe_code)]

use std::io;
use std::ptr;

use chaveiro_core::secret::SecretBytes;
use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use zeroize::Zeroize;

use super::{CredentialStore, validate_name, validate_secret_length};
use crate::win32::{last_error, wide};

/// Target names of the application's credentials start with this.
const TARGET_PREFIX: &str = "chaveiro/";

/// Secrets as generic credentials named `chaveiro/<name>` in the user's Credential
/// Manager, persisted on this machine only (`CRED_PERSIST_LOCAL_MACHINE`): a roaming
/// profile does not carry them elsewhere.
#[derive(Debug)]
pub struct CredentialManagerStore {
    target_prefix: String,
}

impl CredentialManagerStore {
    /// The store of the current user's `chaveiro/` credentials.
    #[must_use]
    pub fn new() -> Self {
        Self { target_prefix: TARGET_PREFIX.to_owned() }
    }

    /// A store under another prefix, so tests never touch the application's credentials.
    #[cfg(test)]
    fn with_target_prefix(target_prefix: &str) -> Self {
        Self { target_prefix: target_prefix.to_owned() }
    }

    fn target(&self, name: &str) -> io::Result<Vec<u16>> {
        validate_name(name)?;
        Ok(wide(&format!("{}{name}", self.target_prefix)))
    }
}

impl Default for CredentialManagerStore {
    fn default() -> Self {
        Self::new()
    }
}

/// A credential `CredReadW` returned. Dropping it wipes the secret bytes in the system's
/// buffer and frees it.
struct ReadCredential(*mut CREDENTIALW);

impl ReadCredential {
    fn blob(&mut self) -> &mut [u8] {
        // SAFETY: `CredReadW` succeeded, so the pointer is a valid CREDENTIALW until freed.
        let credential = unsafe { &*self.0 };
        let length = credential.CredentialBlobSize as usize;
        if credential.CredentialBlob.is_null() || length == 0 {
            return &mut [];
        }
        // SAFETY: the blob is `length` writable bytes inside the same allocation, borrowed
        // no longer than `self`.
        unsafe { std::slice::from_raw_parts_mut(credential.CredentialBlob, length) }
    }
}

impl Drop for ReadCredential {
    fn drop(&mut self) {
        self.blob().zeroize();
        // SAFETY: the pointer came from `CredReadW` and is freed exactly once.
        unsafe { CredFree(self.0.cast()) };
    }
}

fn last_error_is_not_found() -> bool {
    io::Error::last_os_error().raw_os_error() == Some(ERROR_NOT_FOUND as i32)
}

impl CredentialStore for CredentialManagerStore {
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        let target = self.target(name)?;
        let mut credential: *mut CREDENTIALW = ptr::null_mut();
        // SAFETY: `target` is NUL-terminated and `credential` is a writable slot.
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &raw mut credential) };
        if ok == 0 {
            if last_error_is_not_found() {
                return Ok(None);
            }
            return Err(last_error("CredReadW"));
        }
        let mut credential = ReadCredential(credential);
        // `to_vec` allocates exactly the length, so the secret is not moved again.
        Ok(Some(SecretBytes::new(credential.blob().to_vec())))
    }

    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        let mut target = self.target(name)?;
        validate_secret_length(secret)?;
        let credential = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            // At most MAX_SECRET_LENGTH, checked above.
            CredentialBlobSize: secret.len() as u32,
            // The API takes a mutable pointer but only reads the blob.
            CredentialBlob: secret.as_ptr().cast_mut(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..CREDENTIALW::default()
        };
        // SAFETY: every pointer in `credential` is valid for the duration of the call.
        if unsafe { CredWriteW(&raw const credential, 0) } == 0 {
            return Err(last_error("CredWriteW"));
        }
        Ok(())
    }

    fn delete(&self, name: &str) -> io::Result<bool> {
        let target = self.target(name)?;
        // SAFETY: `target` is NUL-terminated.
        if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } != 0 {
            return Ok(true);
        }
        if last_error_is_not_found() {
            return Ok(false);
        }
        Err(last_error("CredDeleteW"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::tests::{
        DeleteOnDrop, check_invalid_names_are_refused, check_store_contract,
        credential_manager_lock, unique_test_label,
    };

    /// A store whose targets no other test, run or the application uses.
    fn unique_store(label: &str) -> CredentialManagerStore {
        CredentialManagerStore::with_target_prefix(&format!(
            "chaveiro-test-{}-{label}/",
            unique_test_label()
        ))
    }

    #[test]
    fn credential_manager_meets_the_store_contract() {
        let _serial = credential_manager_lock();
        let store = unique_store("contract");
        // The contract uses these two names; remove them even if it fails halfway.
        let _round_trip = DeleteOnDrop { store: &store, name: "round-trip" };
        let _empty = DeleteOnDrop { store: &store, name: "empty" };
        check_store_contract(&store, "");
    }

    #[test]
    fn credential_manager_refuses_invalid_names() {
        check_invalid_names_are_refused(&unique_store("names"));
    }

    #[test]
    fn credential_manager_targets_carry_the_prefix() {
        let target = CredentialManagerStore::new().target("api-key").unwrap();
        assert_eq!(String::from_utf16_lossy(&target), "chaveiro/api-key\0");
        assert_eq!(CredentialManagerStore::default().target_prefix, TARGET_PREFIX);
    }
}
