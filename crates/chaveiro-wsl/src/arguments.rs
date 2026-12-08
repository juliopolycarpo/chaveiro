// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line of both roles. A handful of options, parsed by hand.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::PathBuf;

/// What this build of the program does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Inside WSL: listens for `ssh` and starts the relay.
    Listener,
    /// On Windows: carries the listener's connections to the agent's pipe.
    Relay,
}

impl Role {
    /// The role of a build for this system.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(windows) { Self::Relay } else { Self::Listener }
    }

    /// The usage text of this role.
    #[must_use]
    pub const fn usage(self) -> &'static str {
        match self {
            Self::Listener => LISTENER_USAGE,
            Self::Relay => RELAY_USAGE,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Listener => "listener",
            Self::Relay => "relay",
        })
    }
}

/// The usage text of the listener.
pub const LISTENER_USAGE: &str = "\
chaveiro-wsl: lets ssh inside WSL use the chaveiro agent running on Windows

It listens on a socket for ssh and starts chaveiro-wsl.exe, the relay, on the Windows
side. The relay hands every request to the agent, which asks you before it signs.

Usage: chaveiro-wsl --relay <path> [--socket <path>] [--pipe-prefix <name>]

Options:
  --relay <path>        chaveiro-wsl.exe, as a path inside WSL (or CHAVEIRO_WSL_RELAY)
  --socket <path>       Listen here instead of $XDG_RUNTIME_DIR/chaveiro/agent.sock
  --pipe-prefix <name>  The CHAVEIRO_PIPE_PREFIX of the agent to reach
  -V, --version         Print the version
  -h, --help            Print this help
";

/// The usage text of the relay.
pub const RELAY_USAGE: &str = "\
chaveiro-wsl.exe: the Windows side of chaveiro's WSL relay

chaveiro-wsl starts it inside WSL and talks to it over standard input and output; it is
not meant to be run by hand.

Usage: chaveiro-wsl.exe [--pipe-prefix <name>]

Options:
  --pipe-prefix <name>  The CHAVEIRO_PIPE_PREFIX of the agent to reach
  -V, --version         Print the version
  -h, --help            Print this help
";

/// The options of a run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// The relay program. Listener only.
    pub relay: Option<PathBuf>,
    /// The socket to listen on. Listener only.
    pub socket: Option<PathBuf>,
    /// The agent's pipe prefix, which the listener passes on to the relay.
    pub pipe_prefix: Option<String>,
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Run with these options.
    Run(Options),
    /// Print the version and exit.
    Version,
    /// Print the usage text and exit.
    Help,
}

/// Parses the arguments after the program name, for `role`.
///
/// # Errors
///
/// A message naming the argument that was not understood.
pub fn parse(
    role: Role,
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Invocation, String> {
    let accepted = match role {
        Role::Listener => "--relay <path> | --socket <path> | --pipe-prefix <name>",
        Role::Relay => "--pipe-prefix <name>",
    };
    let mut options = Options::default();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy().into_owned();
        let (name, inline_value) = match text.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_owned(), Some(value.to_owned()))
            }
            _ => (text.clone(), None),
        };
        let mut value =
            || {
                inline_value.clone().map(OsString::from).or_else(|| arguments.next()).ok_or_else(
                    || format!("({name}): expected a value after it | received: nothing"),
                )
            };
        match (role, name.as_str()) {
            (_, "-h" | "--help") => return Ok(Invocation::Help),
            (_, "-V" | "--version") => return Ok(Invocation::Version),
            (Role::Listener, "--relay") => options.relay = Some(PathBuf::from(value()?)),
            (Role::Listener, "--socket") => options.socket = Some(PathBuf::from(value()?)),
            (_, "--pipe-prefix") => {
                options.pipe_prefix = Some(value()?.to_string_lossy().into_owned());
            }
            _ => {
                return Err(format!(
                    "(argument): expected {accepted} | --version | --help | received: {text}"
                ));
            }
        }
    }
    Ok(Invocation::Run(options))
}

/// The relay program to start: `given` on the command line, else `from_environment`
/// (`CHAVEIRO_WSL_RELAY`), checked to be a file the listener can run.
///
/// # Errors
///
/// A message naming what is missing or wrong, and what was expected.
pub fn relay_program(
    given: Option<PathBuf>,
    from_environment: Option<OsString>,
) -> Result<PathBuf, String> {
    let expected = "the path of chaveiro-wsl.exe as seen from WSL, such as \
                    /mnt/c/Users/<you>/chaveiro/chaveiro-wsl.exe";
    let Some(program) =
        given.or_else(|| from_environment.filter(|value| !value.is_empty()).map(PathBuf::from))
    else {
        return Err(format!(
            "(--relay or CHAVEIRO_WSL_RELAY): expected {expected} | received: neither is set"
        ));
    };
    let refuse = |received: String| {
        Err(format!("(--relay {}): expected {expected} | received: {received}", program.display()))
    };
    let metadata = match fs::metadata(&program) {
        Ok(metadata) => metadata,
        Err(error) => return refuse(error.to_string()),
    };
    if !metadata.is_file() {
        return refuse("something that is not a file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return refuse("a file without permission to execute it".to_owned());
        }
    }
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(role: Role, arguments: &[&str]) -> Result<Invocation, String> {
        parse(role, arguments.iter().map(OsString::from))
    }

    #[test]
    fn the_listener_takes_its_three_options_in_both_spellings() {
        let expected = Invocation::Run(Options {
            relay: Some(PathBuf::from("/mnt/c/r.exe")),
            socket: Some(PathBuf::from("/tmp/s/agent.sock")),
            pipe_prefix: Some("sandbox".to_owned()),
        });
        let spaced = [
            "--relay",
            "/mnt/c/r.exe",
            "--socket",
            "/tmp/s/agent.sock",
            "--pipe-prefix",
            "sandbox",
        ];
        assert_eq!(parse_all(Role::Listener, &spaced), Ok(expected.clone()));
        let joined =
            ["--relay=/mnt/c/r.exe", "--socket=/tmp/s/agent.sock", "--pipe-prefix=sandbox"];
        assert_eq!(parse_all(Role::Listener, &joined), Ok(expected));
        assert_eq!(parse_all(Role::Listener, &[]), Ok(Invocation::Run(Options::default())));
    }

    #[test]
    fn the_relay_takes_only_the_pipe_prefix() {
        assert_eq!(
            parse_all(Role::Relay, &["--pipe-prefix", "p"]),
            Ok(Invocation::Run(Options { pipe_prefix: Some("p".into()), ..Options::default() }))
        );
        assert_eq!(
            parse_all(Role::Relay, &["--socket", "/tmp/x"]).unwrap_err(),
            "(argument): expected --pipe-prefix <name> | --version | --help | received: --socket"
        );
    }

    #[test]
    fn help_version_and_mistakes_are_answered() {
        for role in [Role::Listener, Role::Relay] {
            assert_eq!(parse_all(role, &["-h", "--bogus"]), Ok(Invocation::Help));
            assert_eq!(parse_all(role, &["--version"]), Ok(Invocation::Version));
        }
        assert_eq!(
            parse_all(Role::Listener, &["--relay"]).unwrap_err(),
            "(--relay): expected a value after it | received: nothing"
        );
        assert_eq!(
            parse_all(Role::Listener, &["--verbose"]).unwrap_err(),
            "(argument): expected --relay <path> | --socket <path> | --pipe-prefix <name> | \
             --version | --help | received: --verbose"
        );
    }

    #[test]
    fn each_usage_mentions_its_options() {
        for option in ["--relay", "--socket", "--pipe-prefix", "CHAVEIRO_WSL_RELAY", "--help"] {
            assert!(Role::Listener.usage().contains(option), "option {option}");
        }
        assert!(Role::Relay.usage().contains("--pipe-prefix"));
        assert_eq!(Role::current() == Role::Relay, cfg!(windows));
        assert_eq!(Role::Listener.to_string(), "listener");
        assert_eq!(Role::Relay.to_string(), "relay");
    }

    #[test]
    fn a_missing_relay_program_names_where_it_is_looked_for() {
        let error = relay_program(None, Some(OsString::new())).unwrap_err();
        assert!(
            error.starts_with(
                "(--relay or CHAVEIRO_WSL_RELAY): expected the path of chaveiro-wsl.exe"
            ),
            "received: {error}"
        );
        assert!(error.ends_with("| received: neither is set"), "received: {error}");

        let nowhere = std::env::temp_dir().join("chaveiro-wsl-test-no-such-relay.exe");
        let error = relay_program(Some(nowhere.clone()), None).unwrap_err();
        assert!(
            error.starts_with(&format!("(--relay {})", nowhere.display())),
            "received: {error}"
        );

        let directory = relay_program(Some(std::env::temp_dir()), None).unwrap_err();
        assert!(
            directory.ends_with("received: something that is not a file"),
            "received: {directory}"
        );
    }

    #[test]
    fn the_relay_program_comes_from_the_command_line_before_the_environment() {
        let this_program = std::env::current_exe().unwrap();
        assert_eq!(
            relay_program(Some(this_program.clone()), Some("/elsewhere".into())),
            Ok(this_program.clone())
        );
        assert_eq!(relay_program(None, Some(this_program.clone().into())), Ok(this_program));
    }

    #[cfg(unix)]
    #[test]
    fn a_relay_program_without_permission_to_execute_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let file =
            std::env::temp_dir().join(format!("chaveiro-wsl-test-{}.exe", std::process::id()));
        fs::write(&file, b"MZ").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let error = relay_program(Some(file.clone()), None).unwrap_err();
        assert!(error.ends_with("a file without permission to execute it"), "received: {error}");
        fs::remove_file(file).unwrap();
    }
}
