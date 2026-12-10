// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro-agent --check`: what the daemon would make of its configuration, without
//! starting it.
//!
//! It reads the file and opens the key files the way [`crate::daemon::Daemon::start`]
//! does, so what it reports is what a start would refuse or skip. It binds nothing and
//! talks to no running agent, and it never contacts the vault: that needs the account's
//! password, and a server that is down is no fault of the file.

use std::fmt::Write as _;
use std::path::Path;

use crate::daemon::{read_configuration_silently, require_config_file};
use crate::keys::load_file_keys;

/// What `--check` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// What to print.
    pub text: String,
    /// True when a start would serve everything the file asks for.
    pub passed: bool,
}

impl Report {
    fn passed(text: String) -> Self {
        Self { text, passed: true }
    }

    fn failed(text: String) -> Self {
        Self { text, passed: false }
    }
}

/// How many keys, in words.
fn keys_in_words(count: usize) -> String {
    match count {
        0 => "no keys".to_owned(),
        1 => "1 key".to_owned(),
        count => format!("{count} keys"),
    }
}

/// Checks `config_file`. `home` replaces a leading `~` in the key paths. `explicit` is
/// true when the file came from `--config`, which must name a file that exists.
#[must_use]
pub fn check_configuration(config_file: &Path, home: &Path, explicit: bool) -> Report {
    let path = config_file.display();
    if explicit && let Err(error) = require_config_file(config_file) {
        return Report::failed(format!("{error}\n"));
    }
    let (config, text) = match read_configuration_silently(config_file) {
        Ok(read) => read,
        // The error names the file, and for a file that does not parse every problem.
        Err(error) => return Report::failed(format!("{error}\n")),
    };
    if text.is_none() {
        return Report::passed(format!(
            "No configuration at {path}: the agent would start with no keys from files. \
             Create the file, with a [keys.<name>] table per key, to serve some.\n"
        ));
    }

    let loaded = load_file_keys(&config, home);
    let mut report = if loaded.problems.is_empty() {
        format!(
            "The configuration {path} is valid: {} would be served.\n",
            keys_in_words(loaded.entries.len())
        )
    } else {
        let mut report = format!(
            "The configuration {path} is valid, but {} did not load; {} would be served:\n",
            keys_in_words(loaded.problems.len()),
            keys_in_words(loaded.entries.len()),
        );
        for problem in &loaded.problems {
            let _ = writeln!(report, "  {}  {}", problem.name, problem.message);
        }
        report
    };
    if let Some(vault) = &config.vault {
        let _ = writeln!(
            report,
            "The vault {} was not contacted: its keys are not checked.",
            vault.server
        );
    }
    Report { text: report, passed: loaded.problems.is_empty() }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    /// A home directory with the key fixtures named, and a configuration file beside them.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(label: &str, fixtures: &[&str]) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("chaveiro-agent-check-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            let source =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures");
            for name in fixtures {
                let target = directory.join(name);
                fs::copy(source.join(name), &target).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
                }
            }
            Self(directory)
        }

        fn config(&self, text: &str) -> PathBuf {
            let file = self.0.join("config.toml");
            fs::write(&file, text).unwrap();
            file
        }

        fn check(&self, file: &Path, explicit: bool) -> Report {
            check_configuration(file, &self.0, explicit)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_good_configuration_passes_and_counts_its_keys() {
        let scratch = Scratch::new("good", &["id_ed25519", "id_rsa"]);
        let file = scratch
            .config("[keys.work]\npath = \"~/id_ed25519\"\n\n[keys.legacy]\npath = \"~/id_rsa\"\n");

        let report = scratch.check(&file, false);

        assert!(report.passed, "received: {}", report.text);
        assert_eq!(
            report.text,
            format!("The configuration {} is valid: 2 keys would be served.\n", file.display())
        );
    }

    #[test]
    fn a_configuration_that_does_not_parse_fails_with_every_problem_named() {
        let scratch = Scratch::new("invalid", &[]);
        let file = scratch.config(
            "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\nretain = \"soon\"\n",
        );

        let report = scratch.check(&file, false);

        assert!(!report.passed, "received: {}", report.text);
        assert!(
            report.text.starts_with(&format!("the configuration {} has problems:", file.display())),
            "received: {}",
            report.text
        );
        assert!(report.text.contains("keys.work.gate"), "received: {}", report.text);
        assert!(report.text.contains("keys.work.retain"), "received: {}", report.text);
    }

    #[test]
    fn a_key_that_does_not_load_fails_the_check_and_the_others_are_counted() {
        let scratch = Scratch::new("partial", &["id_ed25519"]);
        let file = scratch.config(
            "[keys.gone]\npath = \"~/no-such-key\"\n\n[keys.work]\npath = \"~/id_ed25519\"\n",
        );

        let report = scratch.check(&file, false);

        assert!(!report.passed, "received: {}", report.text);
        let expected_start = format!(
            "The configuration {} is valid, but 1 key did not load; 1 key would be served:\n",
            file.display()
        );
        assert!(report.text.starts_with(&expected_start), "received: {}", report.text);
        assert!(report.text.contains("\n  gone  "), "received: {}", report.text);
        assert!(!report.text.contains("  work  "), "received: {}", report.text);
    }

    #[test]
    fn a_missing_default_file_passes_but_says_no_keys_would_be_served() {
        let scratch = Scratch::new("absent", &[]);
        let file = scratch.0.join("config.toml");

        let report = scratch.check(&file, false);

        assert!(report.passed, "received: {}", report.text);
        assert!(
            report.text.starts_with(&format!("No configuration at {}", file.display())),
            "received: {}",
            report.text
        );
    }

    #[test]
    fn a_missing_file_named_with_config_fails() {
        let scratch = Scratch::new("typo", &[]);
        let file = scratch.0.join("confg.toml");

        let report = scratch.check(&file, true);

        assert!(!report.passed, "received: {}", report.text);
        assert_eq!(
            report.text,
            format!(
                "(--config {}): expected a file that exists | received: no such file\n",
                file.display()
            )
        );
    }

    #[test]
    fn the_vault_is_named_as_not_contacted() {
        let scratch = Scratch::new("vault", &[]);
        let file = scratch.config("[vault]\nserver = \"https://vault.example.com\"\n");

        let report = scratch.check(&file, false);

        assert!(report.passed, "received: {}", report.text);
        assert!(
            report.text.ends_with(
                "The vault https://vault.example.com was not contacted: its keys are not checked.\n"
            ),
            "received: {}",
            report.text
        );
    }

    #[test]
    fn counts_are_worded_for_zero_one_and_many() {
        assert_eq!(keys_in_words(0), "no keys");
        assert_eq!(keys_in_words(1), "1 key");
        assert_eq!(keys_in_words(3), "3 keys");
    }
}
