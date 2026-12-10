// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's command line. It has three options, so it is parsed by hand.

use std::ffi::OsString;
use std::path::PathBuf;

/// The usage text.
pub const USAGE: &str = "\
chaveiro-agent: the chaveiro daemon

It holds your SSH keys, serves the ssh-agent protocol and asks before signing.
It is normally started at login; use the `chaveiro` command to talk to it.

Usage: chaveiro-agent [--config <file>]

Options:
  -c, --config <file>  Read this configuration instead of the default one. The file
                       must exist
  -V, --version        Print the version
  -h, --help           Print this help
";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Run the daemon.
    Run {
        /// The configuration file, when given.
        config_file: Option<PathBuf>,
    },
    /// Print the version and exit.
    Version,
    /// Print the usage text and exit.
    Help,
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// A message naming the argument that was not understood.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Invocation, String> {
    let mut config_file = None;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("-h" | "--help") => return Ok(Invocation::Help),
            Some("-V" | "--version") => return Ok(Invocation::Version),
            Some("-c" | "--config") => {
                let value = arguments.next().ok_or_else(|| {
                    "(--config): expected a file path after it | received: nothing".to_owned()
                })?;
                config_file = Some(PathBuf::from(value));
            }
            Some(text) if text.starts_with("--config=") => {
                config_file = Some(PathBuf::from(text.trim_start_matches("--config=")));
            }
            _ => {
                return Err(format!(
                    "(argument): expected --config <file> | --version | --help | received: {}",
                    argument.to_string_lossy()
                ));
            }
        }
    }
    Ok(Invocation::Run { config_file })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(arguments: &[&str]) -> Result<Invocation, String> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn no_arguments_runs_with_the_default_configuration() {
        assert_eq!(parse_all(&[]), Ok(Invocation::Run { config_file: None }));
    }

    #[test]
    fn config_is_accepted_in_three_spellings() {
        let expected = Ok(Invocation::Run { config_file: Some(PathBuf::from("/etc/c.toml")) });
        assert_eq!(parse_all(&["--config", "/etc/c.toml"]), expected);
        assert_eq!(parse_all(&["-c", "/etc/c.toml"]), expected);
        assert_eq!(parse_all(&["--config=/etc/c.toml"]), expected);
    }

    #[test]
    fn help_and_version_win_over_what_follows() {
        assert_eq!(parse_all(&["--help", "--bogus"]), Ok(Invocation::Help));
        assert_eq!(parse_all(&["-h"]), Ok(Invocation::Help));
        assert_eq!(parse_all(&["--version"]), Ok(Invocation::Version));
        assert_eq!(parse_all(&["-V"]), Ok(Invocation::Version));
    }

    #[test]
    fn unknown_argument_and_missing_value_are_named() {
        assert_eq!(
            parse_all(&["--verbose"]).unwrap_err(),
            "(argument): expected --config <file> | --version | --help | received: --verbose"
        );
        assert_eq!(
            parse_all(&["--config"]).unwrap_err(),
            "(--config): expected a file path after it | received: nothing"
        );
    }

    #[test]
    fn usage_mentions_every_option() {
        for option in ["--config", "--version", "--help"] {
            assert!(USAGE.contains(option), "option {option}");
        }
    }
}
