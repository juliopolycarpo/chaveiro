// SPDX-License-Identifier: MIT OR Apache-2.0

//! The macOS audit token: eight `u32` words that name one process.
//!
//! The layout is parsed here, apart from the system calls that return it, so it is tested on
//! every host. Apple documents `audit_token_t` as opaque and points at libbsm's
//! `audit_token_to_pid` and friends; those read fixed slots, and xnu fills them in
//! `proc_calc_audit_token` (`bsd/kern/kern_prot.c`):
//!
//! | slot | content                                  | libbsm reader                  |
//! |------|------------------------------------------|--------------------------------|
//! | 0    | audit user ID                            | `audit_token_to_auid`          |
//! | 1    | effective UID                            | `audit_token_to_euid`          |
//! | 2    | effective GID                            | `audit_token_to_egid`          |
//! | 3    | real UID                                 | `audit_token_to_ruid`          |
//! | 4    | real GID                                 | `audit_token_to_rgid`          |
//! | 5    | PID                                      | `audit_token_to_pid`           |
//! | 6    | audit session ID                         | `audit_token_to_asid`          |
//! | 7    | PID version, new for every fork and exec | `audit_token_to_pidversion`    |
//!
//! The PID version comes from one counter that every fork and every exec increments, so a
//! PID handed to a new process, or a process that executed another program, shows another
//! version.

use std::io;

/// Number of `u32` words in an `audit_token_t` (`val[8]` in `osfmk/mach/message.h`).
pub(crate) const AUDIT_TOKEN_WORDS: usize = 8;

/// Size in bytes of an `audit_token_t`.
pub(crate) const AUDIT_TOKEN_BYTES: usize = AUDIT_TOKEN_WORDS * size_of::<u32>();

/// Slot of the effective UID.
const EFFECTIVE_USER_ID_SLOT: usize = 1;
/// Slot of the PID.
const PROCESS_ID_SLOT: usize = 5;
/// Slot of the PID version.
const PROCESS_ID_VERSION_SLOT: usize = 7;

/// An audit token as the kernel returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuditToken {
    words: [u32; AUDIT_TOKEN_WORDS],
}

impl AuditToken {
    /// A token from its eight words, as `task_info(TASK_AUDIT_TOKEN)` fills them.
    pub(crate) fn from_words(words: [u32; AUDIT_TOKEN_WORDS]) -> AuditToken {
        AuditToken { words }
    }

    /// A token from the bytes `getsockopt(LOCAL_PEERTOKEN)` wrote: eight native-endian words.
    ///
    /// # Errors
    ///
    /// Fails with [`io::ErrorKind::InvalidData`] unless `bytes` is exactly
    /// [`AUDIT_TOKEN_BYTES`] long, naming the length received.
    pub(crate) fn from_bytes(bytes: &[u8]) -> io::Result<AuditToken> {
        let (chunks, remainder) = bytes.as_chunks::<{ size_of::<u32>() }>();
        let mut words = [0u32; AUDIT_TOKEN_WORDS];
        if chunks.len() != AUDIT_TOKEN_WORDS || !remainder.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "(audit token): expected {AUDIT_TOKEN_BYTES} bytes | received: {} bytes",
                    bytes.len()
                ),
            ));
        }
        for (word, chunk) in words.iter_mut().zip(chunks) {
            *word = u32::from_ne_bytes(*chunk);
        }
        Ok(AuditToken { words })
    }

    /// The PID the token was issued for.
    pub(crate) fn process_id(&self) -> u32 {
        self.words[PROCESS_ID_SLOT]
    }

    /// The effective UID of the process when the token was issued.
    pub(crate) fn effective_user_id(&self) -> u32 {
        self.words[EFFECTIVE_USER_ID_SLOT]
    }

    /// The PID version: what tells this process from a later one with the same PID.
    pub(crate) fn process_id_version(&self) -> u32 {
        self.words[PROCESS_ID_VERSION_SLOT]
    }
}

/// The name of a `kern_return_t` from `osfmk/mach/kern_return.h`, for the values these calls
/// return; any other value is named by its number only.
pub(crate) fn kern_return_name(status: i32) -> String {
    let name = match status {
        0 => "KERN_SUCCESS",
        1 => "KERN_INVALID_ADDRESS",
        4 => "KERN_INVALID_ARGUMENT",
        5 => "KERN_FAILURE",
        15 => "KERN_INVALID_NAME",
        16 => "KERN_INVALID_TASK",
        17 => "KERN_INVALID_RIGHT",
        18 => "KERN_INVALID_VALUE",
        _ => return format!("kern_return_t {status}"),
    };
    format!("kern_return_t {status} ({name})")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Words that differ in every slot, so a reader of the wrong slot is caught.
    const WORDS: [u32; AUDIT_TOKEN_WORDS] = [100, 501, 20, 502, 21, 4242, 7, 90_001];

    fn bytes_of(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }

    #[test]
    fn the_readers_take_the_slots_libbsm_reads() {
        let token = AuditToken::from_words(WORDS);
        assert_eq!(token.effective_user_id(), 501, "(euid): expected slot 1");
        assert_eq!(token.process_id(), 4242, "(pid): expected slot 5");
        assert_eq!(token.process_id_version(), 90_001, "(pid version): expected slot 7");
    }

    #[test]
    fn bytes_parse_to_the_same_words() {
        let token = AuditToken::from_bytes(&bytes_of(&WORDS)).unwrap();
        assert_eq!(token, AuditToken::from_words(WORDS));
    }

    #[test]
    fn a_token_of_any_other_length_is_refused_by_name() {
        let full = bytes_of(&WORDS);
        assert_eq!(full.len(), AUDIT_TOKEN_BYTES);
        for length in [0, 4, AUDIT_TOKEN_BYTES - 1, AUDIT_TOKEN_BYTES + 1, AUDIT_TOKEN_BYTES + 4] {
            let mut bytes = full.clone();
            bytes.resize(length, 0);
            let error = AuditToken::from_bytes(&bytes).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                error.to_string(),
                format!("(audit token): expected 32 bytes | received: {length} bytes")
            );
        }
    }

    #[test]
    fn kern_return_values_are_named_when_known_and_numbered_always() {
        assert_eq!(kern_return_name(0), "kern_return_t 0 (KERN_SUCCESS)");
        assert_eq!(kern_return_name(5), "kern_return_t 5 (KERN_FAILURE)");
        assert_eq!(kern_return_name(4), "kern_return_t 4 (KERN_INVALID_ARGUMENT)");
        assert_eq!(kern_return_name(1), "kern_return_t 1 (KERN_INVALID_ADDRESS)");
        assert_eq!(kern_return_name(15), "kern_return_t 15 (KERN_INVALID_NAME)");
        assert_eq!(kern_return_name(16), "kern_return_t 16 (KERN_INVALID_TASK)");
        assert_eq!(kern_return_name(17), "kern_return_t 17 (KERN_INVALID_RIGHT)");
        assert_eq!(kern_return_name(18), "kern_return_t 18 (KERN_INVALID_VALUE)");
        assert_eq!(kern_return_name(9999), "kern_return_t 9999");
    }
}
