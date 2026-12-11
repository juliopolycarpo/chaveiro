// SPDX-License-Identifier: GPL-3.0-or-later

//! A file as an attacker who can write the database would plant it: the header is parsed,
//! the key derived when the header asks for little enough, and the rest opened. Nothing
//! may panic, hang or allocate by what the file says rather than by what it holds.

#![no_main]

use chaveiro_kdbx::{CompositeKey, Database, Header, TransformLimits};
use libfuzzer_sys::fuzz_target;

/// What a header may ask for here: enough to reach the derivation, little enough to run
/// thousands of times a second.
const SMALL: TransformLimits = TransformLimits {
    max_aes_rounds: 16,
    max_argon2_memory_bytes: 64 * 1024,
    max_argon2_iterations: 2,
    max_argon2_parallelism: 2,
};

fuzz_target!(|file: &[u8]| {
    let Ok(header) = Header::parse(file) else { return };
    let Ok(key) = CompositeKey::new(Some("fuzz"), None) else { return };
    let Ok(transformed) = header.transform(&key, &SMALL) else { return };
    let _ = Database::open(file, &header, &transformed);
});
