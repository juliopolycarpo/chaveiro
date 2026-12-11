// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: generic credentials in Credential Manager.

#![allow(unsafe_code)]

use std::io;
use std::marker::PhantomData;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::Duration;

use chaveiro_core::secret::SecretBytes;
use windows_sys::Win32::Foundation::{
    ERROR_NOT_FOUND, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
use zeroize::Zeroize;

use super::{CredentialStore, LEGACY_NAMESPACE, validate_name, validate_secret_length};
use crate::win32::{CurrentUser, SecurityDescriptor, last_error, wide};

/// Between the namespace and the entry name in a target: `chaveiro/api-key`.
const TARGET_SEPARATOR: &str = "/";

/// Every chaveiro process holds this mutex while it changes Credential Manager, which
/// loses writes and deletes that several processes make at once (issue #40). The user's
/// SID follows the name, so two users in one session never wait on each other.
const WRITE_MUTEX_NAME: &str = r"Local\chaveiro-credential-manager";

/// Longest wait for [`WRITE_MUTEX_NAME`]. A change holds it for one write and one read,
/// about a quarter of a second: the first read after a change waits that long.
const WRITE_MUTEX_WAIT: Duration = Duration::from_secs(5);

/// Writes or deletes of one entry before a change that does not read back is an error.
const CHANGE_ATTEMPTS: usize = 3;

/// Secrets as generic credentials named `<namespace>/<name>` (`chaveiro/<name>` unless the
/// instance moved its directories, see [`namespace`](super::namespace)) in the user's
/// Credential Manager, persisted on this machine only (`CRED_PERSIST_LOCAL_MACHINE`): a roaming
/// profile does not carry them elsewhere.
///
/// Every write and delete holds the per-user mutex `Local\chaveiro-credential-manager-<SID>`
/// and is read back before it returns; one that does not stick is retried, then reported
/// as an error naming the entry.
#[derive(Debug)]
pub struct CredentialManagerStore {
    target_prefix: String,
    calls: &'static CredentialCalls,
}

/// The Credential Manager calls the store makes, on a target from
/// `CredentialManagerStore::target`. Tests swap in a fake that loses changes.
#[derive(Debug)]
struct CredentialCalls {
    read: fn(&[u16]) -> io::Result<Option<SecretBytes>>,
    write: fn(&mut [u16], &[u8]) -> io::Result<()>,
    delete: fn(&[u16]) -> io::Result<bool>,
}

static SYSTEM_CALLS: CredentialCalls =
    CredentialCalls { read: read_credential, write: write_credential, delete: delete_credential };

impl CredentialManagerStore {
    /// The store of the current user's `chaveiro/` credentials, those of an install that
    /// moved nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::in_namespace(LEGACY_NAMESPACE)
    }

    /// The store of the current user's credentials named `<namespace>/<name>`. A second
    /// instance that moved its directories passes the namespace of its own
    /// ([`namespace`](super::namespace)), so it never meets the credentials of the real one.
    #[must_use]
    pub fn in_namespace(namespace: &str) -> Self {
        Self { target_prefix: format!("{namespace}{TARGET_SEPARATOR}"), calls: &SYSTEM_CALLS }
    }

    /// A store under another prefix, so tests never touch the application's credentials.
    #[cfg(test)]
    fn with_target_prefix(target_prefix: &str) -> Self {
        Self { target_prefix: target_prefix.to_owned(), calls: &SYSTEM_CALLS }
    }

    fn target(&self, name: &str) -> io::Result<Vec<u16>> {
        validate_name(name)?;
        Ok(wide(&format!("{}{name}", self.target_prefix)))
    }

    /// Runs `change` while this process holds [`WRITE_MUTEX_NAME`].
    fn while_holding_the_write_mutex<T>(change: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let mutex = NamedMutex::open_for_user(WRITE_MUTEX_NAME)?;
        let _held = mutex.acquire(WRITE_MUTEX_WAIT)?;
        change()
        // `_held` releases the mutex here, before `mutex` closes the handle.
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

/// The generic credential `target` names, or `None` when there is none.
fn read_credential(target: &[u16]) -> io::Result<Option<SecretBytes>> {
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

/// Writes `secret`, at most `MAX_SECRET_LENGTH` bytes, as the generic credential `target`.
fn write_credential(target: &mut [u16], secret: &[u8]) -> io::Result<()> {
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        // At most MAX_SECRET_LENGTH, checked by the caller.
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

/// Removes the generic credential `target`. Returns false when there was none.
fn delete_credential(target: &[u16]) -> io::Result<bool> {
    // SAFETY: `target` is NUL-terminated.
    if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } != 0 {
        return Ok(true);
    }
    if last_error_is_not_found() {
        return Ok(false);
    }
    Err(last_error("CredDeleteW"))
}

impl CredentialStore for CredentialManagerStore {
    fn get(&self, name: &str) -> io::Result<Option<SecretBytes>> {
        (self.calls.read)(&self.target(name)?)
    }

    fn set(&self, name: &str, secret: &[u8]) -> io::Result<()> {
        let mut target = self.target(name)?;
        validate_secret_length(secret)?;
        Self::while_holding_the_write_mutex(|| {
            let mut found = String::new();
            for _ in 0..CHANGE_ATTEMPTS {
                (self.calls.write)(&mut target, secret)?;
                // Read back: a write lost to a writer outside chaveiro shows up here.
                match (self.calls.read)(&target)? {
                    Some(stored) if stored.expose() == secret => return Ok(()),
                    Some(stored) => found = format!("{} other bytes", stored.len()),
                    None => found = "no entry".to_owned(),
                }
            }
            Err(io::Error::other(format!(
                "(credential {}{name}): expected the {} bytes written to read back | \
                 received: {found} after {CHANGE_ATTEMPTS} writes",
                self.target_prefix,
                secret.len()
            )))
        })
    }

    fn delete(&self, name: &str) -> io::Result<bool> {
        let target = self.target(name)?;
        Self::while_holding_the_write_mutex(|| {
            let mut removed = false;
            for _ in 0..CHANGE_ATTEMPTS {
                removed |= (self.calls.delete)(&target)?;
                // Read back: a delete can be undone by a write made at the same time.
                if (self.calls.read)(&target)?.is_none() {
                    return Ok(removed);
                }
            }
            Err(io::Error::other(format!(
                "(credential {}{name}): expected no entry after a delete | received: still \
                 stored after {CHANGE_ATTEMPTS} deletes",
                self.target_prefix
            )))
        })
    }
}

/// A mutex the user's processes in this session share by name.
struct NamedMutex {
    name: String,
    handle: OwnedHandle,
}

impl NamedMutex {
    /// Opens `<name>-<user SID>`, creating it if no process has it open.
    fn open_for_user(name: &str) -> io::Result<Self> {
        let sid = CurrentUser::query()?.sid_string()?;
        let name = format!("{name}-{sid}");
        // Full access for the user and nobody else, labelled medium integrity, so every
        // process of the user, elevated or not, can open it whoever created it. The
        // creator's defaults are out of this code's hands: the daemon's hardening, for one,
        // cuts its token's default access list down to a few rights (`memory::windows`),
        // short of the full access opening an existing mutex asks for. Had the daemon's
        // defaults applied, the user's other processes could be shut out, their writes
        // failing until the daemon exits.
        let descriptor =
            SecurityDescriptor::from_sddl(&format!("D:P(A;;GA;;;{sid})S:(ML;;NW;;;ME)"))?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.as_raw(),
            bInheritHandle: 0,
        };
        let wide_name = wide(&name);
        // Creates the mutex, or opens it if it exists; the attributes only apply when it
        // is created. Not owned yet: `acquire` waits for it.
        // SAFETY: the name is NUL-terminated and the attributes and the descriptor they
        // point to outlive the call.
        let handle = unsafe { CreateMutexW(&raw const attributes, 0, wide_name.as_ptr()) };
        if handle.is_null() {
            return Err(last_error(&format!("CreateMutexW({name})")));
        }
        // SAFETY: `CreateMutexW` succeeded, so `handle` is an open handle this code owns.
        // `OwnedHandle` closes it exactly once, on drop. The mutex itself lives on while
        // any process has a handle to it.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        Ok(Self { name, handle })
    }

    /// Waits up to `wait` for the mutex. It stays held by this thread until the returned
    /// guard drops.
    fn acquire(&self, wait: Duration) -> io::Result<HeldMutex<'_>> {
        // u32::MAX is INFINITE, which a bounded wait must never become.
        let milliseconds = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX).min(u32::MAX - 1);
        // SAFETY: `handle` is an open mutex handle for as long as `self` lives.
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle(), milliseconds) } {
            WAIT_OBJECT_0 => Ok(HeldMutex { mutex: self, same_thread: PhantomData }),
            // The last owner exited, or crashed, while it held the mutex, and the system
            // handed it to this thread. That is still acquired: the mutex guards no data,
            // only the order of calls into Credential Manager, and a write the owner cut
            // short is caught by the read-back like any other lost write.
            WAIT_ABANDONED => Ok(HeldMutex { mutex: self, same_thread: PhantomData }),
            WAIT_TIMEOUT => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "(mutex {}): expected to hold it within {} ms | received: still held by \
                     another process",
                    self.name,
                    wait.as_millis()
                ),
            )),
            _ => Err(last_error(&format!("WaitForSingleObject({})", self.name))),
        }
    }
}

/// Ownership of a [`NamedMutex`], released on drop. A mutex belongs to the thread that
/// waited for it and only that thread can release it, so the guard cannot be sent to
/// another thread; the borrow keeps the handle open until the release.
struct HeldMutex<'a> {
    mutex: &'a NamedMutex,
    same_thread: PhantomData<*const ()>,
}

impl Drop for HeldMutex<'_> {
    fn drop(&mut self) {
        // SAFETY: the handle is open (borrowed from `mutex`) and this thread owns the
        // mutex, since the guard never leaves the thread that acquired it.
        unsafe { ReleaseMutex(self.mutex.handle.as_raw_handle()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::tests::{
        DeleteOnDrop, check_invalid_names_are_refused, check_store_contract, unique_test_label,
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

    /// Set in a re-executed test binary that plays one writer of the concurrency test:
    /// `<target prefix>|<writer index>|<start time in ms since the epoch>`.
    const WRITER_CHILD_VARIABLE: &str = "CHAVEIRO_TEST_CREDENTIAL_WRITER";
    const WRITER_PROCESSES: usize = 8;
    const ENTRIES_PER_WRITER: usize = 6;

    /// The entries writer `writer` makes: the even ones stay, the odd ones are deleted again.
    fn writer_entries(writer: usize) -> impl Iterator<Item = (String, bool)> {
        (0..ENTRIES_PER_WRITER).map(move |entry| (format!("w{writer}-{entry}"), entry % 2 == 0))
    }

    fn writer_value(name: &str) -> Vec<u8> {
        format!("value of {name}").into_bytes()
    }

    /// Deletes every entry the writers may have made, by exact name and nothing else: this
    /// runs against the user's real Credential Manager. A delete is read back by the store;
    /// one that fails, say on a busy write mutex, is tried again.
    struct DeleteWriterEntries<'a>(&'a CredentialManagerStore);

    impl Drop for DeleteWriterEntries<'_> {
        fn drop(&mut self) {
            for writer in 0..WRITER_PROCESSES {
                for (name, _) in writer_entries(writer) {
                    for _ in 0..3 {
                        if self.0.delete(&name).is_ok() {
                            break;
                        }
                    }
                }
            }
        }
    }

    /// The child half of the test below; does nothing unless the parent started it.
    #[test]
    fn concurrent_writer_child() {
        let Ok(task) = std::env::var(WRITER_CHILD_VARIABLE) else { return };
        let [prefix, writer, start] = task.split('|').collect::<Vec<_>>()[..] else {
            panic!(
                "({WRITER_CHILD_VARIABLE}): expected <prefix>|<writer>|<start> | received: {task}"
            )
        };
        let writer: usize = writer.parse().unwrap();
        let start = std::time::UNIX_EPOCH + Duration::from_millis(start.parse().unwrap());
        // Every writer starts at the same moment, so their writes overlap.
        if let Ok(wait) = start.duration_since(std::time::SystemTime::now()) {
            std::thread::sleep(wait);
        }
        let store = CredentialManagerStore::with_target_prefix(prefix);
        for (name, _) in writer_entries(writer) {
            store.set(&name, &writer_value(&name)).unwrap();
        }
        for (name, kept) in writer_entries(writer) {
            if !kept {
                assert!(store.delete(&name).unwrap(), "(delete {name}): expected true");
            }
        }
    }

    /// Regression for issue #40: Credential Manager loses changes that several processes
    /// make at once, deletes most of all. Here several processes write and then delete
    /// distinct entries at the same time, outside any nextest test group; every write and
    /// every delete must stick. Without the write mutex and the read-back, each of eight runs
    /// lost between 3 and 16 of the 24 deletes.
    #[test]
    fn concurrent_writers_in_several_processes_lose_nothing() {
        let prefix = format!("chaveiro-test-{}-concurrent/", unique_test_label());
        let store = CredentialManagerStore::with_target_prefix(&prefix);
        let _cleanup = DeleteWriterEntries(&store);
        // Far enough ahead that every child has started by then.
        let start = std::time::SystemTime::now() + Duration::from_millis(1500);
        let start_ms = start.duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
        let children: Vec<_> = (0..WRITER_PROCESSES)
            .map(|writer| {
                // The test filter is the path without the crate name.
                let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        &format!("{module}::concurrent_writer_child"),
                        "--exact",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(WRITER_CHILD_VARIABLE, format!("{prefix}|{writer}|{start_ms}"))
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
            })
            .collect();
        // Every child is waited for before anything is checked, so the cleanup never runs
        // while one of them still writes.
        let outputs: Vec<_> = children
            .into_iter()
            .map(|child| child.and_then(std::process::Child::wait_with_output))
            .collect();
        for output in outputs {
            let output = output.unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed"),
                "(writer process): expected one passing test | received: {}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let mut lost = Vec::new();
        for writer in 0..WRITER_PROCESSES {
            for (name, kept) in writer_entries(writer) {
                let found = store.get(&name).unwrap();
                match (kept, found) {
                    (true, None) => lost.push(format!("{name}: write lost")),
                    (true, Some(value)) if value.expose() != writer_value(&name) => {
                        lost.push(format!("{name}: other value"));
                    }
                    (false, Some(_)) => lost.push(format!("{name}: delete lost")),
                    _ => {}
                }
            }
        }
        assert!(
            lost.is_empty(),
            "(entries after {WRITER_PROCESSES} concurrent writers): expected every write and \
             delete to stick | received {} lost: {lost:?}",
            lost.len()
        );
    }

    /// A Credential Manager in memory that loses the next writes or deletes it is told
    /// to, as the real one does under concurrent writers. State is per thread: the store
    /// calls it on the thread of the test.
    mod losing_credential_manager {
        use std::cell::RefCell;
        use std::collections::HashMap;

        use super::*;

        #[derive(Default)]
        pub(super) struct State {
            pub(super) entries: HashMap<Vec<u16>, Vec<u8>>,
            pub(super) writes_to_lose: usize,
            pub(super) deletes_to_lose: usize,
            pub(super) writes: usize,
            pub(super) deletes: usize,
        }

        thread_local! {
            pub(super) static STATE: RefCell<State> = RefCell::default();
        }

        fn read(target: &[u16]) -> io::Result<Option<SecretBytes>> {
            Ok(STATE.with_borrow(|state| state.entries.get(target).cloned().map(SecretBytes::new)))
        }

        fn write(target: &mut [u16], secret: &[u8]) -> io::Result<()> {
            STATE.with_borrow_mut(|state| {
                state.writes += 1;
                if state.writes_to_lose > 0 {
                    state.writes_to_lose -= 1;
                } else {
                    state.entries.insert(target.to_vec(), secret.to_vec());
                }
            });
            Ok(())
        }

        fn delete(target: &[u16]) -> io::Result<bool> {
            STATE.with_borrow_mut(|state| {
                state.deletes += 1;
                if state.deletes_to_lose > 0 {
                    state.deletes_to_lose -= 1;
                    // The system reports the delete done, and the entry is back anyway.
                    return Ok(state.entries.contains_key(target));
                }
                Ok(state.entries.remove(target).is_some())
            })
        }

        pub(super) static CALLS: CredentialCalls = CredentialCalls { read, write, delete };

        /// A store over this fake, which starts out empty and losing nothing.
        pub(super) fn store() -> CredentialManagerStore {
            STATE.set(State::default());
            CredentialManagerStore { target_prefix: "fake/".to_owned(), calls: &CALLS }
        }
    }

    #[test]
    fn a_write_that_does_not_read_back_is_written_again() {
        let store = losing_credential_manager::store();
        losing_credential_manager::STATE.with_borrow_mut(|state| state.writes_to_lose = 1);
        store.set("api-key", b"kept").unwrap();
        assert_eq!(store.get("api-key").unwrap().unwrap().expose(), b"kept");
        let writes = losing_credential_manager::STATE.with_borrow(|state| state.writes);
        assert_eq!(writes, 2, "(writes): expected the lost one and its retry");
    }

    #[test]
    fn a_write_that_never_reads_back_is_an_error_naming_the_entry() {
        let store = losing_credential_manager::store();
        losing_credential_manager::STATE.with_borrow_mut(|state| state.writes_to_lose = 99);
        let error = store.set("api-key", b"lost").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(credential fake/api-key): expected the 4 bytes written to read back | received: \
             no entry after 3 writes"
        );
        let writes = losing_credential_manager::STATE.with_borrow(|state| state.writes);
        assert_eq!(writes, CHANGE_ATTEMPTS, "(writes): expected one per attempt");
    }

    #[test]
    fn a_write_that_reads_back_another_value_names_its_length() {
        let store = losing_credential_manager::store();
        store.set("api-key", b"older value").unwrap();
        losing_credential_manager::STATE.with_borrow_mut(|state| state.writes_to_lose = 99);
        let error = store.set("api-key", b"newer").unwrap_err();
        assert!(
            error.to_string().ends_with("received: 11 other bytes after 3 writes"),
            "(error): expected the length of what was found | received: {error}"
        );
    }

    #[test]
    fn a_delete_that_does_not_stick_is_made_again() {
        let store = losing_credential_manager::store();
        store.set("api-key", b"gone").unwrap();
        losing_credential_manager::STATE.with_borrow_mut(|state| state.deletes_to_lose = 1);
        assert!(store.delete("api-key").unwrap(), "(delete): expected true");
        assert!(store.get("api-key").unwrap().is_none(), "(get after delete): expected None");
        let deletes = losing_credential_manager::STATE.with_borrow(|state| state.deletes);
        assert_eq!(deletes, 2, "(deletes): expected the lost one and its retry");
        assert!(!store.delete("api-key").unwrap(), "(second delete): expected false");
    }

    #[test]
    fn a_delete_that_never_sticks_is_an_error_naming_the_entry() {
        let store = losing_credential_manager::store();
        store.set("api-key", b"stays").unwrap();
        losing_credential_manager::STATE.with_borrow_mut(|state| state.deletes_to_lose = 99);
        let error = store.delete("api-key").unwrap_err();
        assert_eq!(
            error.to_string(),
            "(credential fake/api-key): expected no entry after a delete | received: still \
             stored after 3 deletes"
        );
    }

    /// A mutex name no other test or process uses.
    fn unique_mutex_name(label: &str) -> String {
        format!(r"Local\chaveiro-test-{}-{label}", unique_test_label())
    }

    #[test]
    fn a_named_mutex_carries_the_user_sid_in_its_name() {
        let base = unique_mutex_name("sid");
        let mutex = NamedMutex::open_for_user(&base).unwrap();
        let sid = CurrentUser::query().unwrap().sid_string().unwrap();
        assert_eq!(mutex.name, format!("{base}-{sid}"));
    }

    /// The access list and integrity label of the object behind `handle`, as SDDL.
    fn access_and_label_of(handle: &OwnedHandle) -> String {
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        };

        use crate::win32::LocalAllocation;

        let parts = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: the handle is open and every output is a writable slot or null.
        let status = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_KERNEL_OBJECT,
                parts,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        assert_eq!(status, 0, "(GetSecurityInfo): expected success | received: {status}");
        let _descriptor = LocalAllocation(descriptor);
        access_and_label_sddl(descriptor)
    }

    /// The access list and integrity label of `descriptor`, as SDDL. Windows writes
    /// well-known SIDs as aliases here (the built-in Administrator is `LA`), so an expected
    /// value has to go through this same conversion to compare.
    fn access_and_label_sddl(
        descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
    ) -> String {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION};

        use crate::win32::{LocalAllocation, from_wide_nul};

        let parts = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the descriptor is valid and `text` is a writable slot.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                parts,
                &raw mut text,
                ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "(ConvertSecurityDescriptorToString): {}", io::Error::last_os_error());
        let _text = LocalAllocation(text.cast());
        // SAFETY: the call succeeded, so `text` is a NUL-terminated string.
        unsafe { from_wide_nul(text) }
    }

    /// Every process of the user, elevated or not, hardened daemon or not, must be able to
    /// open the mutex whichever of them creates it: the descriptor is set explicitly,
    /// granting the user's SID full access at medium integrity, and nobody else anything.
    #[test]
    fn a_named_mutex_admits_the_user_at_medium_integrity_and_nobody_else() {
        let mutex = NamedMutex::open_for_user(&unique_mutex_name("access")).unwrap();
        let sid = CurrentUser::query().unwrap().sid_string().unwrap();
        // 0x1f0001 is MUTEX_ALL_ACCESS; the system marks the label auto-inherited (AI).
        let expected =
            SecurityDescriptor::from_sddl(&format!("D:P(A;;0x1f0001;;;{sid})S:AI(ML;;NW;;;ME)"))
                .unwrap();
        assert_eq!(
            access_and_label_of(&mutex.handle),
            access_and_label_sddl(expected.as_raw()),
            "(mutex descriptor): expected full access for {sid} only, at medium integrity"
        );
    }

    /// The comparison above must hold for a user Windows writes as an alias, as on CI,
    /// where the tests run as the built-in Administrator.
    #[test]
    fn a_descriptor_naming_an_aliased_sid_reads_back_as_its_alias() {
        // `LA` is RID 500 in the machine's own domain: the current user's SID with its
        // last part replaced (the tests run as a local account).
        let sid = CurrentUser::query().unwrap().sid_string().unwrap();
        let (domain, _) = sid.rsplit_once('-').unwrap();
        let administrator = format!("{domain}-500");
        let descriptor =
            SecurityDescriptor::from_sddl(&format!("D:P(A;;0x1f0001;;;{administrator})")).unwrap();
        assert_eq!(access_and_label_sddl(descriptor.as_raw()), "D:P(A;;0x1f0001;;;LA)");
    }

    #[test]
    fn a_held_named_mutex_times_out_with_its_name_and_the_wait() {
        let base = unique_mutex_name("timeout");
        let (held, release) = (std::sync::Barrier::new(2), std::sync::Barrier::new(2));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mutex = NamedMutex::open_for_user(&base).unwrap();
                let _held = mutex.acquire(Duration::from_secs(5)).unwrap();
                held.wait();
                release.wait();
            });
            held.wait();
            let mutex = NamedMutex::open_for_user(&base).unwrap();
            let error = mutex.acquire(Duration::from_millis(100)).map(|_| ()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "received: {error}");
            assert_eq!(
                error.to_string(),
                format!(
                    "(mutex {}): expected to hold it within 100 ms | received: still held by \
                     another process",
                    mutex.name
                )
            );
            release.wait();
            // Released by the other thread, so it is free again.
            assert!(mutex.acquire(Duration::from_secs(5)).is_ok(), "(after release)");
        });
    }

    #[test]
    fn an_abandoned_named_mutex_counts_as_acquired() {
        let base = unique_mutex_name("abandoned");
        // Opened first: with no handle left, the mutex would vanish with the thread, and
        // the next open would create a fresh one instead of finding it abandoned.
        let mutex = NamedMutex::open_for_user(&base).unwrap();
        // Not a scoped thread: a scope returns once the closure is done, which can be before
        // the system has ended the thread, while `join` waits for the thread itself.
        let abandon = || {
            let base = base.clone();
            std::thread::spawn(move || {
                let mutex = NamedMutex::open_for_user(&base).unwrap();
                // Never released: the thread ends holding it, which abandons it.
                std::mem::forget(mutex.acquire(Duration::from_secs(5)).unwrap());
            })
            .join()
            .unwrap();
        };

        // The setup does abandon it: the system reports that to the next waiter, once.
        abandon();
        // SAFETY: the handle is open while `mutex` lives. A zero wait only polls.
        let raw = unsafe { WaitForSingleObject(mutex.handle.as_raw_handle(), 0) };
        assert_eq!(raw, WAIT_ABANDONED, "(raw wait): expected WAIT_ABANDONED | received: {raw}");
        // SAFETY: the poll above made this thread the owner.
        unsafe { ReleaseMutex(mutex.handle.as_raw_handle()) };

        abandon();
        let held = mutex.acquire(Duration::from_millis(100));
        assert!(held.is_ok(), "(abandoned mutex): expected acquired | received: {:?}", held.err());
    }

    #[test]
    fn a_change_runs_while_the_write_mutex_is_held() {
        let blocked = CredentialManagerStore::while_holding_the_write_mutex(|| {
            // Another thread is another owner: it must wait, and here it times out.
            std::thread::spawn(|| {
                let mutex = NamedMutex::open_for_user(WRITE_MUTEX_NAME).unwrap();
                mutex.acquire(Duration::from_millis(50)).map(|_| ()).unwrap_err().kind()
            })
            .join()
            .map_err(|_| io::Error::other("(waiting thread): expected no panic"))
        })
        .unwrap();
        assert_eq!(blocked, io::ErrorKind::TimedOut, "(second owner): expected to wait");
    }

    #[test]
    fn credential_manager_targets_carry_the_prefix() {
        let target = CredentialManagerStore::new().target("api-key").unwrap();
        assert_eq!(String::from_utf16_lossy(&target), "chaveiro/api-key\0");
        assert_eq!(CredentialManagerStore::default().target_prefix, "chaveiro/");
    }

    #[test]
    fn a_namespace_names_the_targets_and_the_legacy_one_is_chaveiro() {
        let store = CredentialManagerStore::in_namespace("chaveiro-0123456789abcdef");
        let target = store.target("api-key").unwrap();
        assert_eq!(String::from_utf16_lossy(&target), "chaveiro-0123456789abcdef/api-key\0");
        assert_eq!(
            CredentialManagerStore::in_namespace(LEGACY_NAMESPACE).target_prefix,
            CredentialManagerStore::new().target_prefix,
            "(legacy namespace): expected the targets of an install with no overrides"
        );
    }

    /// Two instances with different namespaces keep different entries under the same name.
    /// The namespaces are this test's own, so only its entries are created and deleted.
    #[test]
    fn stores_of_different_namespaces_do_not_see_each_others_entries() {
        let label = unique_test_label();
        let first = CredentialManagerStore::in_namespace(&format!("chaveiro-test-{label}-first"));
        let second = CredentialManagerStore::in_namespace(&format!("chaveiro-test-{label}-second"));
        let _first = DeleteOnDrop { store: &first, name: "api-key" };
        let _second = DeleteOnDrop { store: &second, name: "api-key" };

        first.set("api-key", b"one").unwrap();
        assert!(second.get("api-key").unwrap().is_none(), "(second namespace): expected None");
        second.set("api-key", b"two").unwrap();
        assert_eq!(first.get("api-key").unwrap().unwrap().expose(), b"one");
        // A logout of one instance leaves the other's entry alone.
        assert!(first.delete("api-key").unwrap(), "(first delete): expected true");
        assert!(first.get("api-key").unwrap().is_none());
        assert_eq!(second.get("api-key").unwrap().unwrap().expose(), b"two");
    }
}
