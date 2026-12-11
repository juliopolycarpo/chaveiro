// SPDX-License-Identifier: GPL-3.0-or-later

//! Times the key derivation of a database header, to compare builds:
//!
//! ```sh
//! cargo run --release -p chaveiro-kdbx --features test-support --example kdf_timing -- \
//!     argon2d 64 10 2 5
//! ```
//!
//! The arguments are the variant (`argon2d` or `argon2id`), the memory in MiB, the passes,
//! the lanes and how many times to derive. It prints one line per derivation, in
//! microseconds, with the first byte of the result: two builds must print the same one.

use std::time::Instant;

use chaveiro_kdbx::test_support::{Kdbx4Writer, WriterKdf};
use chaveiro_kdbx::{Argon2Variant, CompositeKey, Header, TransformLimits};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [variant, memory_mib, iterations, parallelism, samples] = arguments.as_slice() else {
        return Err("expected: <argon2d|argon2id> <MiB> <passes> <lanes> <samples>".into());
    };
    let variant = match variant.as_str() {
        "argon2d" => Argon2Variant::D,
        "argon2id" => Argon2Variant::Id,
        other => return Err(format!("expected argon2d | argon2id | received: {other}").into()),
    };
    let writer = Kdbx4Writer {
        kdf: WriterKdf::Argon2 {
            variant,
            version: 0x13,
            memory_bytes: memory_mib.parse::<u64>()? << 20,
            iterations: iterations.parse()?,
            parallelism: parallelism.parse()?,
        },
        ..Kdbx4Writer::new()
    };
    let header_bytes = writer.header_bytes();
    let header = Header::parse(&header_bytes)?;
    let key = CompositeKey::new(Some("a password to time"), None)?;
    for _ in 0..samples.parse::<u32>()? {
        let start = Instant::now();
        let transformed = header.transform(&key, &TransformLimits::HARD)?;
        let micros = start.elapsed().as_micros();
        println!("{micros} {:02x}", transformed.as_bytes()[0]);
    }
    Ok(())
}
