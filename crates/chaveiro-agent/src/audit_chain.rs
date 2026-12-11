// SPDX-License-Identifier: GPL-3.0-or-later

//! The hash chain of the audit log: every line carries the SHA-256 of the line before it, in
//! a `prev` field, so that a line edited or removed afterwards shows at the next one.
//!
//! The hash is of the line as written, without its line end, so it covers `prev` too and
//! the chain cannot be rebuilt from some point on without writing every line after it.
//! A program that can write the file can do that, which is why the hash of each line is
//! also sent to the system log (see [`crate::audit_log`]).

use std::fmt::Write as _;

use chaveiro_core::audit::{AuditChainBreak, AuditChainProblem};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// What the first line of a log that has no line before it carries as `prev`.
pub(crate) const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The hash of `line`, without its line end, as 64 lowercase hex digits.
pub(crate) fn line_hash(line: &[u8]) -> String {
    let digest = Sha256::digest(line);
    let mut hex = String::with_capacity(64);
    for byte in digest.iter() {
        // Writing to a `String` cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// The `prev` field of a line, for the lines that read as JSON at all.
#[derive(Deserialize)]
struct PreviousHash {
    #[serde(default)]
    prev: Option<String>,
}

/// What a line says about its predecessor.
enum Claim {
    /// The line does not read as a JSON object: cut short by a crash, or damaged.
    Unreadable,
    /// It reads, and has no `prev`: written before the chain existed, or stripped of it.
    Absent,
    /// The hash it carries.
    Hash(String),
}

fn claim_of(line: &[u8]) -> Claim {
    match serde_json::from_slice::<PreviousHash>(line) {
        Err(_) => Claim::Unreadable,
        Ok(PreviousHash { prev: None }) => Claim::Absent,
        Ok(PreviousHash { prev: Some(hash) }) => Claim::Hash(hash),
    }
}

/// Checks the lines of a log, oldest first, against the chain.
///
/// The first line it is given has nothing before it to be checked against: a log starts
/// at its oldest file kept, not at its first line ever written.
#[derive(Default)]
pub(crate) struct ChainChecker {
    /// The hash of the line checked last.
    previous: Option<String>,
    /// A line with `prev` was seen: from there on every readable line must carry one.
    chained: bool,
}

impl ChainChecker {
    /// Checks the next `line`, number `number` of `file`.
    pub(crate) fn check(
        &mut self,
        file: &str,
        number: u64,
        line: &[u8],
    ) -> Option<AuditChainBreak> {
        let claim = claim_of(line);
        let broken = match (&self.previous, &claim) {
            (Some(expected), Claim::Hash(found)) if found != expected => Some(AuditChainBreak {
                file: file.to_owned(),
                line: Some(number),
                problem: AuditChainProblem::Mismatch,
                expected: expected.clone(),
                found: Some(found.clone()),
            }),
            (Some(expected), Claim::Absent) if self.chained => Some(AuditChainBreak {
                file: file.to_owned(),
                line: Some(number),
                problem: AuditChainProblem::Missing,
                expected: expected.clone(),
                found: None,
            }),
            _ => None,
        };
        if matches!(claim, Claim::Hash(_)) {
            self.chained = true;
        }
        self.previous = Some(line_hash(line));
        broken
    }

    /// The hash of the newest line checked, if there was one.
    pub(crate) fn newest(&self) -> Option<&str> {
        self.previous.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chained_line(body: &str, previous: &str) -> String {
        format!("{{\"n\":\"{body}\",\"prev\":\"{previous}\"}}")
    }

    /// Three lines written one after another, as the log writes them.
    fn three_lines() -> [String; 3] {
        let first = chained_line("one", GENESIS);
        let second = chained_line("two", &line_hash(first.as_bytes()));
        let third = chained_line("three", &line_hash(second.as_bytes()));
        [first, second, third]
    }

    fn breaks_in(lines: &[&str]) -> Vec<AuditChainBreak> {
        let mut checker = ChainChecker::default();
        lines
            .iter()
            .enumerate()
            .filter_map(|(index, line)| {
                checker.check("audit.jsonl", index as u64 + 1, line.as_bytes())
            })
            .collect()
    }

    #[test]
    fn line_hash_is_the_sha256_of_the_bytes_in_lowercase_hex() {
        assert_eq!(
            line_hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(line_hash(b"").len(), 64);
    }

    #[test]
    fn an_intact_chain_has_no_break() {
        let [first, second, third] = three_lines();
        assert_eq!(breaks_in(&[&first, &second, &third]), []);
    }

    #[test]
    fn an_edited_line_shows_at_the_line_after_it() {
        let [first, second, third] = three_lines();
        let edited = second.replace("two", "2");
        let found = breaks_in(&[&first, &edited, &third]);
        assert_eq!(
            found,
            [AuditChainBreak {
                file: "audit.jsonl".into(),
                line: Some(3),
                problem: AuditChainProblem::Mismatch,
                expected: line_hash(edited.as_bytes()),
                found: Some(line_hash(second.as_bytes())),
            }]
        );
    }

    #[test]
    fn a_removed_line_shows_at_the_line_that_followed_it() {
        let [first, _second, third] = three_lines();
        let found = breaks_in(&[&first, &third]);
        assert_eq!(found.len(), 1, "received: {found:?}");
        assert_eq!((found[0].line, found[0].problem), (Some(2), AuditChainProblem::Mismatch));
        assert_eq!(found[0].expected, line_hash(first.as_bytes()));
    }

    #[test]
    fn lines_written_before_the_chain_existed_are_not_a_break() {
        // Two plain lines, then the first chained one, which names the last plain line.
        let plain_a = "{\"n\":\"a\"}";
        let plain_b = "{\"n\":\"b\"}";
        let start = chained_line("start", &line_hash(plain_b.as_bytes()));
        assert_eq!(breaks_in(&[plain_a, plain_b, &start]), []);
    }

    #[test]
    fn a_line_stripped_of_its_hash_after_the_chain_began_is_a_break() {
        let [first, _second, third] = three_lines();
        let stripped = "{\"n\":\"two\"}";
        let found = breaks_in(&[&first, stripped, &third]);
        assert_eq!(found[0].problem, AuditChainProblem::Missing);
        assert_eq!((found[0].line, found[0].found.as_deref()), (Some(2), None));
        assert_eq!(found[0].expected, line_hash(first.as_bytes()));
    }

    #[test]
    fn a_line_cut_short_by_a_crash_does_not_break_the_chain_after_it() {
        let first = chained_line("one", GENESIS);
        let cut = "{\"n\":\"tw";
        // The writer hashed the bytes it found at the end of the file, cut line included.
        let after = chained_line("three", &line_hash(cut.as_bytes()));
        assert_eq!(breaks_in(&[&first, cut, &after]), []);
    }

    #[test]
    fn the_first_line_given_is_not_checked_against_anything() {
        let [_first, second, third] = three_lines();
        assert_eq!(breaks_in(&[&second, &third]), []);
    }

    #[test]
    fn newest_is_the_hash_of_the_last_line_checked() {
        let [first, second, _third] = three_lines();
        let mut checker = ChainChecker::default();
        assert_eq!(checker.newest(), None);
        checker.check("audit.jsonl", 1, first.as_bytes());
        checker.check("audit.jsonl", 2, second.as_bytes());
        assert_eq!(checker.newest(), Some(line_hash(second.as_bytes()).as_str()));
    }
}
