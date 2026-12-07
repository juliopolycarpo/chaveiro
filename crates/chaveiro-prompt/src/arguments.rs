// SPDX-License-Identifier: GPL-3.0-or-later

//! The prompter's command line. It has three options, so it is parsed by hand.

use std::ffi::OsString;
use std::path::PathBuf;

/// The usage text.
pub const USAGE: &str = "\
chaveiro-prompt: the approval dialog of the chaveiro daemon

The daemon starts it when a request needs your approval. It reads one request as a
JSON line on standard input, shows it, and writes your answer on standard output.

Usage: chaveiro-prompt [--request <file>]

Options:
  -r, --request <file>  Read the request from this file, answer once and exit;
                        this is how the dialog is tried without a daemon
  -V, --version         Print the version
  -h, --help            Print this help
";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Show a request.
    Ask {
        /// The file holding the request; standard input when absent.
        request_file: Option<PathBuf>,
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
    let mut request_file = None;
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("-h" | "--help") => return Ok(Invocation::Help),
            Some("-V" | "--version") => return Ok(Invocation::Version),
            Some("-r" | "--request") => {
                let value = arguments.next().ok_or_else(|| {
                    "(--request): expected a file path after it | received: nothing".to_owned()
                })?;
                request_file = Some(PathBuf::from(value));
            }
            Some(text) if text.starts_with("--request=") => {
                request_file = Some(PathBuf::from(text.trim_start_matches("--request=")));
            }
            _ => {
                return Err(format!(
                    "(argument): expected --request <file> | --version | --help | received: {}",
                    argument.to_string_lossy()
                ));
            }
        }
    }
    Ok(Invocation::Ask { request_file })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(arguments: &[&str]) -> Result<Invocation, String> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn no_arguments_reads_the_request_from_standard_input() {
        assert_eq!(parse_all(&[]), Ok(Invocation::Ask { request_file: None }));
    }

    #[test]
    fn request_file_is_accepted_in_three_spellings() {
        let expected = Ok(Invocation::Ask { request_file: Some(PathBuf::from("login.json")) });
        assert_eq!(parse_all(&["--request", "login.json"]), expected);
        assert_eq!(parse_all(&["-r", "login.json"]), expected);
        assert_eq!(parse_all(&["--request=login.json"]), expected);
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
            parse_all(&["--approve"]).unwrap_err(),
            "(argument): expected --request <file> | --version | --help | received: --approve"
        );
        assert_eq!(
            parse_all(&["--request"]).unwrap_err(),
            "(--request): expected a file path after it | received: nothing"
        );
    }

    #[test]
    fn usage_mentions_every_option() {
        for option in ["--request", "--version", "--help"] {
            assert!(USAGE.contains(option), "option {option}");
        }
    }
}
