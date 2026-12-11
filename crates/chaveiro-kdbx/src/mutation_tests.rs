// SPDX-License-Identifier: GPL-3.0-or-later

//! Mutation tests: damaged inputs must come back as `Err` or as a database, never as a
//! panic, and never by allocating past the caps. The mutations come from a seeded
//! generator, so a failure reproduces: the failing seed and iteration are in the message.
//!
//! These run in the normal `cargo test` in well under a second each. A panic in any mutated
//! run fails the whole test with the iteration that caused it.

use crate::error::KdbxError;
use crate::header::Header;
use crate::kdf::TransformLimits;
use crate::keeagent::KeeAgentSettings;
use crate::key::CompositeKey;
use crate::limits::ParseLimits;
use crate::model::Database;
use crate::test_support::{
    Kdbx3Writer, Kdbx4Writer, TestEntry, TestGroup, TestRng, database_xml, with_header_hash,
};

const SEED: u64 = 0x6B64_6278_5F66_757A;
/// Mutated headers may ask for any KDF cost; these keep each run in microseconds while
/// still exercising the limit checks.
const SMALL_TRANSFORM: TransformLimits = TransformLimits {
    max_aes_rounds: 2_000,
    max_argon2_memory_bytes: 1 << 20,
    max_argon2_iterations: 4,
    max_argon2_parallelism: 4,
};

fn small_parse_limits() -> ParseLimits {
    ParseLimits {
        max_file_bytes: 1 << 20,
        max_payload_bytes: 1 << 20,
        max_block_bytes: 1 << 16,
        max_xml_depth: 48,
        max_xml_elements: 20_000,
        ..ParseLimits::HARD
    }
}

fn key() -> CompositeKey {
    CompositeKey::new(Some("mutation"), None).unwrap()
}

fn tree() -> TestGroup {
    let mut mail = TestEntry::login(3, "Mail", "ana", "current");
    mail.history = vec![TestEntry::login(3, "Mail", "ana", "old")];
    mail.attachments = vec![("a.txt".into(), 0)];
    TestGroup {
        uuid: [1; 16],
        name: "Root".into(),
        entries: vec![TestEntry::login(2, "Bank", "bob", "secret"), mail],
        groups: vec![TestGroup {
            uuid: [9; 16],
            name: "Bin".into(),
            entries: vec![TestEntry::login(5, "Gone", "eve", "x")],
            groups: vec![],
        }],
    }
}

fn v4_writer() -> Kdbx4Writer {
    let mut writer = Kdbx4Writer::new();
    writer.binaries = vec![b"attachment".to_vec()];
    writer.block_size = 128;
    writer
}

/// One random damage to `bytes`.
fn mutate(rng: &mut TestRng, bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if out.is_empty() {
        return out;
    }
    match rng.below(7) {
        0 => {
            for _ in 0..=rng.below(3) {
                let at = rng.below(out.len());
                out[at] ^= 1 << rng.below(8);
            }
        }
        1 => out.truncate(rng.below(out.len())),
        2 => {
            // A length or count field set to a value that stresses an allocation.
            const INTERESTING: [u32; 7] =
                [0, 1, 0x7F, 0xFFFF, 0x7FFF_FFFF, 0xFFFF_FFFF, 0x8000_0000];
            let at = rng.below(out.len());
            let value = INTERESTING[rng.below(INTERESTING.len())].to_le_bytes();
            for (offset, byte) in value.iter().enumerate() {
                if let Some(slot) = out.get_mut(at + offset) {
                    *slot = *byte;
                }
            }
        }
        3 => {
            let from = rng.below(out.len());
            let to = (from + 1 + rng.below(16)).min(out.len());
            out.drain(from..to);
        }
        4 => {
            let from = rng.below(out.len());
            let to = (from + 1 + rng.below(32)).min(out.len());
            let copy = out[from..to].to_vec();
            let at = rng.below(out.len());
            out.splice(at..at, copy);
        }
        5 => {
            let at = rng.below(out.len());
            let noise: Vec<u8> = (0..=rng.below(8)).map(|_| rng.below(256) as u8).collect();
            out.splice(at..at, noise);
        }
        _ => {
            let at = rng.below(out.len());
            out[at] = rng.below(256) as u8;
        }
    }
    out
}

/// The outcome of one run, so a test can check that it exercised both paths.
#[derive(Default, Debug)]
struct Tally {
    opened: usize,
    refused: usize,
    wrong_key: usize,
}

impl Tally {
    fn record(&mut self, result: Result<Database, KdbxError>) {
        match result {
            Ok(_) => self.opened += 1,
            Err(KdbxError::WrongKey) => self.wrong_key += 1,
            Err(_) => self.refused += 1,
        }
    }
}

#[test]
fn mutated_headers_are_parsed_and_transformed_without_panicking() {
    let writer = v4_writer();
    let xml = database_xml("m", None, &tree(), &mut writer.protector());
    let file = writer.write(&key(), &xml);
    let header_length = Header::parse(&file).unwrap().len();
    let mut rng = TestRng::new(SEED);
    let mut tally = Tally::default();
    let mut parsed = 0;
    for _ in 0..3_000 {
        // Mutate only the header part, then whatever follows is the original file.
        let mut damaged = mutate(&mut rng, &file[..header_length]);
        damaged.extend_from_slice(&file[header_length..]);
        let Ok(header) = Header::parse(&damaged) else { continue };
        parsed += 1;
        match header.transform(&key(), &SMALL_TRANSFORM) {
            Ok(transformed) => tally.record(Database::open_with_limits(
                &damaged,
                &header,
                &transformed,
                &small_parse_limits(),
            )),
            Err(_) => tally.refused += 1,
        }
    }
    assert!(parsed > 100, "too few mutated headers parsed ({parsed}) to exercise the transform");
    assert!(tally.refused + tally.wrong_key > 0, "no mutated header was refused: {tally:?}");
}

#[test]
fn mutated_kdbx4_bodies_never_panic_and_mostly_fail_the_hmac() {
    let writer = v4_writer();
    let xml = database_xml("m", None, &tree(), &mut writer.protector());
    let file = writer.write(&key(), &xml);
    let header = Header::parse(&file).unwrap();
    let transformed = header.transform(&key(), &SMALL_TRANSFORM).unwrap();
    let mut rng = TestRng::new(SEED ^ 1);
    let original = Database::open(&file, &header, &transformed).unwrap();
    let mut tally = Tally::default();
    for iteration in 0..4_000 {
        let mut damaged = file[..header.len()].to_vec();
        damaged.extend(mutate(&mut rng, &file[header.len()..]));
        let result =
            Database::open_with_limits(&damaged, &header, &transformed, &small_parse_limits());
        // Bytes appended after the end block are ignored, so a mutation there still opens;
        // what it opens must be the original content, since every block is authenticated.
        if let Ok(database) = &result {
            let titles = |db: &Database| -> Vec<String> {
                db.entries().iter().map(|e| e.title().unwrap_or_default().to_owned()).collect()
            };
            assert_eq!(
                titles(database),
                titles(&original),
                "iteration {iteration}: a damaged body opened with different content"
            );
        }
        tally.record(result);
    }
    assert!(tally.opened < 100, "most damaged bodies should be refused: {tally:?}");
    assert!(tally.refused > 0, "no mutation reached the block layer: {tally:?}");
}

#[test]
fn mutated_decrypted_xml_never_panics_and_sometimes_still_reads() {
    let writer = v4_writer();
    let xml = database_xml("m", Some([9; 16]), &tree(), &mut writer.protector());
    let mut rng = TestRng::new(SEED ^ 2);
    let mut tally = Tally::default();
    for _ in 0..1_500 {
        let damaged = mutate(&mut rng, xml.as_bytes());
        let damaged = String::from_utf8_lossy(&damaged).into_owned();
        let file = writer.write(&key(), &damaged);
        let header = Header::parse(&file).unwrap();
        let transformed = header.transform(&key(), &SMALL_TRANSFORM).unwrap();
        tally.record(Database::open_with_limits(
            &file,
            &header,
            &transformed,
            &small_parse_limits(),
        ));
    }
    assert!(tally.refused > 0 && tally.opened > 0, "both outcomes expected: {tally:?}");
    assert_eq!(tally.wrong_key, 0, "the key is right: {tally:?}");
}

#[test]
fn mutated_kdbx3_files_never_panic() {
    let writer = Kdbx3Writer::new();
    let xml = with_header_hash(&database_xml("m", None, &tree(), &mut writer.protector()));
    let file = writer.write(&key(), &xml);
    let header = Header::parse(&file).unwrap();
    let transformed = header.transform(&key(), &SMALL_TRANSFORM).unwrap();
    let mut rng = TestRng::new(SEED ^ 3);
    let mut tally = Tally::default();
    for _ in 0..3_000 {
        let mut damaged = file[..header.len()].to_vec();
        damaged.extend(mutate(&mut rng, &file[header.len()..]));
        tally.record(Database::open_with_limits(
            &damaged,
            &header,
            &transformed,
            &small_parse_limits(),
        ));
    }
    assert_eq!(tally.opened, 0, "a damaged KDBX 3 body opened: {tally:?}");
}

#[test]
fn mutated_kdbx3_headers_never_panic() {
    let writer = Kdbx3Writer::new();
    let xml = with_header_hash(&database_xml("m", None, &tree(), &mut writer.protector()));
    let file = writer.write(&key(), &xml);
    let header_length = Header::parse(&file).unwrap().len();
    let mut rng = TestRng::new(SEED ^ 4);
    for _ in 0..3_000 {
        let mut damaged = mutate(&mut rng, &file[..header_length]);
        damaged.extend_from_slice(&file[header_length..]);
        if let Ok(header) = Header::parse(&damaged)
            && let Ok(transformed) = header.transform(&key(), &SMALL_TRANSFORM)
        {
            let _ =
                Database::open_with_limits(&damaged, &header, &transformed, &small_parse_limits());
        }
    }
}

#[test]
fn mutated_keeagent_settings_never_panic() {
    let settings = br#"<?xml version="1.0"?><EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey><LifetimeConstraintDuration>600</LifetimeConstraintDuration><Location><SelectedType>attachment</SelectedType><AttachmentName>id</AttachmentName><FileName/></Location></EntrySettings>"#;
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(String::from_utf8_lossy(settings).encode_utf16().flat_map(u16::to_le_bytes));
    let mut rng = TestRng::new(SEED ^ 5);
    for base in [settings.to_vec(), utf16] {
        assert!(KeeAgentSettings::parse(&base).is_ok());
        for _ in 0..2_000 {
            let _ = KeeAgentSettings::parse(&mutate(&mut rng, &base));
        }
    }
}

#[test]
fn mutated_key_files_never_panic() {
    let v2 = b"<?xml version=\"1.0\"?><KeyFile><Meta><Version>2.0</Version></Meta><Key>\
               <Data Hash=\"0A0B0C0D\">00010203 04050607 08090A0B 0C0D0E0F 10111213 14151617 18191A1B 1C1D1E1F</Data></Key></KeyFile>";
    let v1 = b"<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=</Data></Key></KeyFile>";
    let mut rng = TestRng::new(SEED ^ 6);
    for base in [&v1[..], &v2[..], &[7u8; 32][..], &[b'a'; 64][..]] {
        for _ in 0..2_000 {
            let _ = CompositeKey::new(None, Some(&mutate(&mut rng, base)));
        }
    }
}

#[test]
fn random_bytes_are_never_a_database() {
    let mut rng = TestRng::new(SEED ^ 7);
    for length in [0usize, 1, 7, 8, 12, 64, 500] {
        for _ in 0..200 {
            let bytes: Vec<u8> = (0..length).map(|_| rng.below(256) as u8).collect();
            assert!(Header::parse(&bytes).is_err(), "random {length} bytes parsed as a header");
        }
    }
}
