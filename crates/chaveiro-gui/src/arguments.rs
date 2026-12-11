// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's command line. It has a few options, so it is parsed by hand, as the
//! dialog's is.

use std::ffi::OsString;
use std::path::PathBuf;

use chaveiro_i18n::tr;

/// Whether this build has the fixture mode, the `fixtures` feature.
pub const FIXTURES_BUILT: bool = cfg!(feature = "fixtures");

/// The refusal of `--fixture` by a build without the fixture mode.
pub const FIXTURES_MISSING: &str = "(--fixture): expected a build with the fixtures feature | received: a build without it; build with --features fixtures";

/// The usage text, up to the `--fixture` option, which reads differently in a build without
/// the fixture mode. The option names and the column they start in stay as they are in
/// every language; only the descriptions are translated.
fn usage_head() -> &'static str {
    tr!("\
chaveiro-gui: the password manager window of chaveiro

Shows the vault's items and the SSH keys of the running chaveiro-agent. Passwords are
typed in the agent's own dialog, never in this window.

Usage: chaveiro-gui [--fixture <dir>] [--scheme light|dark] [--tray [--hidden]]

Options:
")
}

fn usage_fixture_option(fixtures_built: bool) -> &'static str {
    if fixtures_built {
        // These literals start on the line of the quote: after a `\` line end Rust drops the
        // next line's indent, and the options are indented by two spaces.
        tr!("  --fixture <dir>        Show canned data from a fixture directory instead of the agent;
                         see crates/chaveiro-gui/fixtures
")
    } else {
        tr!("  --fixture <dir>        Not in this build: build with --features fixtures to show
                         canned data from crates/chaveiro-gui/fixtures
")
    }
}

fn usage_tail() -> &'static str {
    tr!("  --scheme light|dark    Use this color scheme instead of the system's
  --tray                 Put an icon in the tray; closing the window hides it there.
                         The agent passes it to the window it starts
  --hidden               Start hidden in the tray (with --tray)
  -V, --version          Print the version
  -h, --help             Print this help
")
}

/// The usage text of this build, in the language in use.
#[must_use]
pub fn usage() -> String {
    usage_for(FIXTURES_BUILT)
}

/// The usage text of a build with or without the fixture mode.
fn usage_for(fixtures_built: bool) -> String {
    format!("{}{}{}", usage_head(), usage_fixture_option(fixtures_built), usage_tail())
}

/// A color scheme forced from the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Dark text on light surfaces.
    Light,
    /// Light text on dark surfaces.
    Dark,
}

/// Whether the command line asks for a tray icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrayRequest {
    /// No icon: closing the window closes it.
    #[default]
    None,
    /// An icon, with the window shown.
    Shown,
    /// An icon, with the window hidden until asked for.
    Hidden,
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Open the window.
    Open {
        /// Serve the window from this fixture directory instead of the agent.
        fixture: Option<PathBuf>,
        /// The color scheme; the system's when absent.
        scheme: Option<Scheme>,
        /// Whether the window gets a tray icon, and starts hidden in it.
        tray: TrayRequest,
    },
    /// Print the version and exit.
    Version,
    /// Print the usage text and exit.
    Help,
}

fn value_of(
    option: &str,
    inline: Option<&str>,
    arguments: &mut impl Iterator<Item = OsString>,
) -> Result<OsString, String> {
    match inline {
        Some(value) => Ok(OsString::from(value)),
        None => arguments
            .next()
            .ok_or_else(|| format!("({option}): expected a value after it | received: nothing")),
    }
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// A message naming the argument that was not understood, or [`FIXTURES_MISSING`] for
/// `--fixture` in a build without the fixture mode.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Invocation, String> {
    parse_for(arguments, FIXTURES_BUILT)
}

/// [`parse`] for a build with or without the fixture mode. The tests always have it, so they
/// pass `false` here to see the refusal.
fn parse_for(
    arguments: impl IntoIterator<Item = OsString>,
    fixtures_built: bool,
) -> Result<Invocation, String> {
    let mut fixture = None;
    let mut scheme = None;
    let (mut tray, mut hidden) = (false, false);
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy().into_owned();
        let (option, inline) = match text.split_once('=') {
            Some((option, value)) if option.starts_with("--") => (option.to_owned(), Some(value)),
            _ => (text.clone(), None),
        };
        match option.as_str() {
            "-h" | "--help" => return Ok(Invocation::Help),
            "-V" | "--version" => return Ok(Invocation::Version),
            "--fixture" if !fixtures_built => return Err(FIXTURES_MISSING.to_owned()),
            "--fixture" => {
                fixture = Some(PathBuf::from(value_of("--fixture", inline, &mut arguments)?))
            }
            "--scheme" => {
                let value = value_of("--scheme", inline, &mut arguments)?;
                scheme = Some(match value.to_str() {
                    Some("light") => Scheme::Light,
                    Some("dark") => Scheme::Dark,
                    _ => {
                        return Err(format!(
                            "(--scheme): expected light | dark | received: {}",
                            value.to_string_lossy()
                        ));
                    }
                });
            }
            "--tray" if inline.is_none() => tray = true,
            "--hidden" if inline.is_none() => hidden = true,
            _ => {
                return Err(format!(
                    "(argument): expected --fixture <dir> | --scheme light|dark | --tray | --hidden | --version | --help | received: {text}"
                ));
            }
        }
    }
    let tray = match (tray, hidden) {
        (false, false) => TrayRequest::None,
        (true, false) => TrayRequest::Shown,
        (true, true) => TrayRequest::Hidden,
        // Hidden with no icon to come back through.
        (false, true) => {
            return Err("(--hidden): expected --tray with it | received: --hidden alone".to_owned());
        }
    };
    Ok(Invocation::Open { fixture, scheme, tray })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(arguments: &[&str]) -> Result<Invocation, String> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn no_arguments_open_the_window_on_the_agent() {
        assert_eq!(
            parse_all(&[]),
            Ok(Invocation::Open { fixture: None, scheme: None, tray: TrayRequest::None })
        );
    }

    #[test]
    fn fixture_and_scheme_are_accepted_with_or_without_an_equals_sign() {
        let expected = Ok(Invocation::Open {
            fixture: Some(PathBuf::from("fixtures/vault")),
            scheme: Some(Scheme::Dark),
            tray: TrayRequest::None,
        });
        assert_eq!(parse_all(&["--fixture", "fixtures/vault", "--scheme", "dark"]), expected);
        assert_eq!(parse_all(&["--fixture=fixtures/vault", "--scheme=dark"]), expected);
        assert_eq!(
            parse_all(&["--scheme", "light"]),
            Ok(Invocation::Open {
                fixture: None,
                scheme: Some(Scheme::Light),
                tray: TrayRequest::None
            })
        );
    }

    #[test]
    fn the_tray_is_asked_for_shown_or_hidden_and_hidden_needs_it() {
        let tray_of = |arguments: &[&str]| match parse_all(arguments) {
            Ok(Invocation::Open { tray, .. }) => Ok(tray),
            other => Err(format!("{other:?}")),
        };
        assert_eq!(tray_of(&["--tray"]), Ok(TrayRequest::Shown));
        assert_eq!(tray_of(&["--hidden", "--tray"]), Ok(TrayRequest::Hidden));
        assert_eq!(tray_of(&["--fixture", "f", "--tray"]), Ok(TrayRequest::Shown));
        assert_eq!(
            parse_all(&["--hidden"]).unwrap_err(),
            "(--hidden): expected --tray with it | received: --hidden alone"
        );
        assert!(
            parse_all(&["--tray=yes"]).is_err(),
            "(--tray=yes): expected a flag without a value to refuse one"
        );
    }

    #[test]
    fn help_and_version_win_over_what_follows() {
        assert_eq!(parse_all(&["--help", "--bogus"]), Ok(Invocation::Help));
        assert_eq!(parse_all(&["-h"]), Ok(Invocation::Help));
        assert_eq!(parse_all(&["--version"]), Ok(Invocation::Version));
        assert_eq!(parse_all(&["-V"]), Ok(Invocation::Version));
    }

    #[test]
    fn unknown_arguments_bad_schemes_and_missing_values_are_named() {
        assert_eq!(
            parse_all(&["--unlock"]).unwrap_err(),
            "(argument): expected --fixture <dir> | --scheme light|dark | --tray | --hidden | --version | --help | received: --unlock"
        );
        assert_eq!(
            parse_all(&["--scheme", "blue"]).unwrap_err(),
            "(--scheme): expected light | dark | received: blue"
        );
        assert_eq!(
            parse_all(&["--fixture"]).unwrap_err(),
            "(--fixture): expected a value after it | received: nothing"
        );
    }

    #[test]
    fn usage_mentions_every_option() {
        for fixtures_built in [true, false] {
            let usage = usage_for(fixtures_built);
            for option in ["--fixture", "--scheme", "--tray", "--hidden", "--version", "--help"] {
                assert!(
                    usage.contains(option),
                    "(usage, fixtures built: {fixtures_built}): expected {option} | received:\n{usage}"
                );
            }
        }
    }

    #[test]
    fn the_tests_are_built_with_the_fixture_mode() {
        // The self dev-dependency in Cargo.toml turns the feature on for every test build;
        // without it this fails to compile.
        const {
            assert!(
                FIXTURES_BUILT,
                "(FIXTURES_BUILT): expected true in a test build | received: false"
            );
        }
        assert_eq!(usage(), usage_for(true));
    }

    #[test]
    fn usage_says_how_to_get_the_fixture_mode_when_it_is_missing() {
        let usage = usage_for(false);
        assert!(
            usage.contains("build with --features fixtures"),
            "(usage, fixtures missing): expected the feature to build with | received:\n{usage}"
        );
        assert!(
            !usage_for(true).contains("Not in this build"),
            "(usage, fixtures built): expected no mention of a missing fixture mode"
        );
    }

    #[test]
    fn a_build_without_the_fixture_mode_refuses_fixture() {
        let parse_without =
            |arguments: &[&str]| parse_for(arguments.iter().map(OsString::from), false);
        let refusal = "(--fixture): expected a build with the fixtures feature | received: a build without it; build with --features fixtures";
        assert_eq!(parse_without(&["--fixture", "fixtures/vault"]).unwrap_err(), refusal);
        assert_eq!(parse_without(&["--fixture=fixtures/vault"]).unwrap_err(), refusal);
        // Everything else parses as in a build with it.
        assert_eq!(
            parse_without(&["--scheme", "dark", "--tray"]),
            Ok(Invocation::Open {
                fixture: None,
                scheme: Some(Scheme::Dark),
                tray: TrayRequest::Shown
            })
        );
    }

    #[test]
    fn the_english_usage_indents_every_option_by_two_spaces() {
        let usage = usage_for(true);
        for option in ["--fixture", "--scheme", "--tray", "--hidden", "-V, --version", "-h, --help"]
        {
            assert!(
                usage.lines().any(|line| line.starts_with(&format!("  {option}"))),
                "(usage): expected a line starting with two spaces and {option} | received:\n{usage}"
            );
        }
    }

    #[test]
    fn the_usage_in_portuguese_describes_the_options_and_keeps_their_names() {
        chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
            for fixtures_built in [true, false] {
                let usage = usage_for(fixtures_built);
                assert_ne!(
                    usage,
                    chaveiro_i18n::with_language(chaveiro_i18n::Language::English, || usage_for(
                        fixtures_built
                    )),
                    "(usage, fixtures built: {fixtures_built}): expected Portuguese text"
                );
                assert!(usage.contains("Uso: chaveiro-gui"), "(usage): expected `Uso:` | {usage}");
                for option in [
                    "--fixture <dir>",
                    "--scheme light|dark",
                    "--tray",
                    "--hidden",
                    "-V, --version",
                    "-h, --help",
                ] {
                    assert!(
                        usage.lines().any(|line| line.starts_with(&format!("  {option}"))),
                        "(usage, fixtures built: {fixtures_built}): expected a line starting with two spaces and {option} | received:\n{usage}"
                    );
                }
            }
            assert!(
                usage_for(false).contains("compile com --features fixtures"),
                "(usage, fixtures missing): expected the feature to build with, in Portuguese"
            );
        });
    }
}
