// SPDX-License-Identifier: GPL-3.0-or-later

//! A key file in any of its formats: XML of version 1 or 2, 32 raw bytes, 64 hexadecimal
//! digits, or anything else, which is hashed.

#![no_main]

use chaveiro_kdbx::CompositeKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|key_file: &[u8]| {
    let _ = CompositeKey::new(Some("fuzz"), Some(key_file));
    let _ = CompositeKey::new(None, Some(key_file));
});
