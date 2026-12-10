// SPDX-License-Identifier: MIT OR Apache-2.0

//! `struct proc_uniqidentifierinfo`, which `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)` fills.
//!
//! xnu declares it in `bsd/sys/proc_info_private.h` (it moved there from `proc_info.h`; the
//! header still says "This structure is API" and asserts its size is 56). The kernel fills it
//! in `proc_piduniqidentifierinfo` (`bsd/kern/proc_info.c`) and asks for no privilege: the
//! flavor is on the `NO_CHECK_SAME_USER` list, so it reads another user's process too.
//!
//! `p_uniqueid` is a 64-bit counter the kernel never hands out twice while it runs, and
//! `p_idversion` is the same `proc_pidversion` that fills slot 7 of the audit token. The
//! layout is parsed here, apart from the system call, so it is tested on every host.

use std::io;
use std::mem::offset_of;

/// The kernel's layout, field for field. Only the offsets are read from it.
#[repr(C)]
#[allow(dead_code, reason = "mirrors the C struct; only its layout is used")]
struct ProcUniqIdentifierInfo {
    p_uuid: [u8; 16],
    p_uniqueid: u64,
    p_puniqueid: u64,
    p_idversion: i32,
    p_orig_ppidversion: i32,
    p_reserve2: u64,
    p_reserve3: u64,
}

/// Size in bytes of `struct proc_uniqidentifierinfo`, which the kernel writes in full.
pub(crate) const UNIQUE_IDENTITY_BYTES: usize = size_of::<ProcUniqIdentifierInfo>();

// xnu's `_Static_assert(sizeof(struct proc_uniqidentifierinfo) == 56)`, and the offsets the
// parser reads.
const _: () = assert!(UNIQUE_IDENTITY_BYTES == 56);
const _: () = assert!(offset_of!(ProcUniqIdentifierInfo, p_uniqueid) == 16);
const _: () = assert!(offset_of!(ProcUniqIdentifierInfo, p_idversion) == 32);

/// The two fields of `proc_uniqidentifierinfo` that pin a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UniqueIdentity {
    /// `p_uniqueid`: never reused while the kernel runs.
    pub(crate) unique_id: u64,
    /// `p_idversion`: the audit token's PID version.
    pub(crate) process_id_version: u32,
}

impl UniqueIdentity {
    /// The identity from the bytes the kernel wrote, in native byte order.
    ///
    /// # Errors
    ///
    /// Fails with [`io::ErrorKind::InvalidData`] unless `bytes` is exactly
    /// [`UNIQUE_IDENTITY_BYTES`] long, naming the length received.
    pub(crate) fn from_bytes(bytes: &[u8]) -> io::Result<UniqueIdentity> {
        let field = |offset: usize, width: usize| bytes.get(offset..offset + width);
        let unique_id = field(offset_of!(ProcUniqIdentifierInfo, p_uniqueid), 8);
        let version = field(offset_of!(ProcUniqIdentifierInfo, p_idversion), 4);
        match (bytes.len() == UNIQUE_IDENTITY_BYTES, unique_id, version) {
            (true, Some(unique_id), Some(version)) => Ok(UniqueIdentity {
                unique_id: u64::from_ne_bytes(unique_id.try_into().unwrap_or_default()),
                // The kernel stores the version as `int32_t` and the audit token as `u32`;
                // the bits are the same.
                process_id_version: u32::from_ne_bytes(version.try_into().unwrap_or_default()),
            }),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "(proc_uniqidentifierinfo): expected {UNIQUE_IDENTITY_BYTES} bytes | \
                     received: {} bytes",
                    bytes.len()
                ),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A struct whose every field differs, so a reader of the wrong offset is caught.
    fn kernel_bytes() -> Vec<u8> {
        let mut bytes = Vec::with_capacity(UNIQUE_IDENTITY_BYTES);
        bytes.extend_from_slice(&[0xAB; 16]);
        bytes.extend_from_slice(&0x0102_0304_0506_0708_u64.to_ne_bytes());
        bytes.extend_from_slice(&77_u64.to_ne_bytes());
        bytes.extend_from_slice(&90_001_i32.to_ne_bytes());
        bytes.extend_from_slice(&5_i32.to_ne_bytes());
        bytes.extend_from_slice(&[0xCD; 16]);
        bytes
    }

    #[test]
    fn the_parser_reads_p_uniqueid_and_p_idversion() {
        let bytes = kernel_bytes();
        assert_eq!(bytes.len(), 56, "(fixture): expected the 56 bytes xnu asserts");
        assert_eq!(
            UniqueIdentity::from_bytes(&bytes).unwrap(),
            UniqueIdentity { unique_id: 0x0102_0304_0506_0708, process_id_version: 90_001 },
            "(proc_uniqidentifierinfo): expected p_uniqueid at 16 and p_idversion at 32"
        );
    }

    #[test]
    fn a_struct_of_any_other_length_is_refused_by_name() {
        let full = kernel_bytes();
        for length in [0, 20, 36, UNIQUE_IDENTITY_BYTES - 1, UNIQUE_IDENTITY_BYTES + 1] {
            let mut bytes = full.clone();
            bytes.resize(length, 0);
            let error = UniqueIdentity::from_bytes(&bytes).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                error.to_string(),
                format!("(proc_uniqidentifierinfo): expected 56 bytes | received: {length} bytes")
            );
        }
    }
}
