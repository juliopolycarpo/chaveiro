// SPDX-License-Identifier: GPL-3.0-or-later

//! Where chaveiro keeps its files and listens, following each system's conventions.
//!
//! Every location can be moved with an environment variable, which is also how a test or a
//! second instance runs beside the real one:
//!
//! | Variable | Moves |
//! | --- | --- |
//! | `CHAVEIRO_CONFIG_DIR` | `config.toml` |
//! | `CHAVEIRO_CACHE_DIR` | the offline vault cache |
//! | `CHAVEIRO_STATE_DIR` | the audit log |
//! | `CHAVEIRO_RUNTIME_DIR` | the sockets (Unix) |
//! | `CHAVEIRO_PIPE_PREFIX` | the pipe names (Windows) |

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

const APP: &str = "chaveiro";

/// The system whose conventions apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum System {
    /// Linux and other XDG systems.
    Linux,
    /// macOS.
    MacOs,
    /// Windows.
    Windows,
}

impl System {
    /// The system this binary was built for.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

/// An address the local IPC transport can listen on or connect to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A Unix domain socket at this path.
    UnixSocket(PathBuf),
    /// A Windows named pipe with this name, without the `\\.\pipe\` prefix.
    NamedPipe(String),
}

impl Endpoint {
    /// The value for `IdentityAgent` in `~/.ssh/config`.
    ///
    /// A pipe is written with forward slashes: the OpenSSH configuration parser eats one
    /// backslash of `\\.\pipe\name`.
    #[must_use]
    pub fn identity_agent(&self) -> String {
        match self {
            Self::UnixSocket(path) => path.display().to_string(),
            Self::NamedPipe(name) => format!("//./pipe/{name}"),
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket(path) => write!(f, "{}", path.display()),
            Self::NamedPipe(name) => write!(f, r"\\.\pipe\{name}"),
        }
    }
}

/// A location could not be worked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathsError {
    /// What was being located.
    pub location: &'static str,
    /// The variables that would have settled it, in the order they are tried.
    pub tried: &'static [&'static str],
}

impl fmt::Display for PathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "({}): expected an absolute path in one of {} | received: none set",
            self.location,
            self.tried.join(", ")
        )
    }
}

impl std::error::Error for PathsError {}

/// Every location chaveiro uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// Holds `config.toml`.
    pub config_dir: PathBuf,
    /// Holds the offline copy of the vault.
    pub cache_dir: PathBuf,
    /// Holds the audit log.
    pub state_dir: PathBuf,
    /// Where `ssh` reaches the agent.
    pub agent: Endpoint,
    /// Where the CLI and the GUI reach the daemon.
    pub control: Endpoint,
    /// Where the WSL relay reaches the agent. Windows only: requests arriving here are
    /// classified as coming from WSL.
    pub wsl: Option<Endpoint>,
}

impl Paths {
    /// Resolves the locations for the running process.
    pub fn from_process_environment() -> Result<Self, PathsError> {
        Self::from_variables(&|name| std::env::var_os(name))
    }

    /// Resolves the locations for the running process with `variable` in place of the
    /// environment, for a program that takes some of them from its command line.
    pub fn from_variables(variable: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, PathsError> {
        Self::resolve(System::current(), variable, &current_user_id())
    }

    /// Resolves the locations for `system` from `variable`, a lookup of environment
    /// variables. `user_id` tells users apart where a name is machine-wide: the numeric id
    /// on Unix, the account name on Windows.
    pub fn resolve(
        system: System,
        variable: &dyn Fn(&str) -> Option<OsString>,
        user_id: &str,
    ) -> Result<Self, PathsError> {
        // An empty or relative value is treated as unset, as the XDG specification asks.
        let absolute = |name: &str| {
            variable(name).map(PathBuf::from).filter(|path| is_absolute_for(system, path))
        };
        let first = |location: &'static str, tried: &'static [&'static str], suffix: &[&str]| {
            // The first variable is the chaveiro override and is used as it is; the others
            // are system directories that get the application's own subdirectory.
            let mut names = tried.iter();
            if let Some(path) = names.next().and_then(|name| absolute(name)) {
                return Ok(path);
            }
            names
                .find_map(|name| absolute(name))
                .map(|base| suffix.iter().fold(base, |path, part| path.join(part)))
                .ok_or(PathsError { location, tried })
        };

        match system {
            System::Linux => {
                let home = absolute("HOME");
                // `tried` ends in HOME, which is not a base like the others: the XDG
                // default sits in a dot directory under it.
                let xdg = |location: &'static str,
                           tried: &'static [&'static str; 3],
                           home_relative: &str| {
                    let [override_name, xdg_name, _home] = *tried;
                    absolute(override_name)
                        .or_else(|| absolute(xdg_name).map(|base| base.join(APP)))
                        .or_else(|| home.as_ref().map(|home| home.join(home_relative).join(APP)))
                        .ok_or(PathsError { location, tried })
                };
                let runtime_dir = first(
                    "runtime directory",
                    &["CHAVEIRO_RUNTIME_DIR", "XDG_RUNTIME_DIR"],
                    &[APP],
                )
                // No session manager set one up: a per-user directory under /tmp, whose
                // ownership and mode the transport checks before using it.
                .unwrap_or_else(|_| PathBuf::from(format!("/tmp/{APP}-{user_id}")));
                Ok(Self {
                    config_dir: xdg(
                        "configuration directory",
                        &["CHAVEIRO_CONFIG_DIR", "XDG_CONFIG_HOME", "HOME"],
                        ".config",
                    )?,
                    cache_dir: xdg(
                        "cache directory",
                        &["CHAVEIRO_CACHE_DIR", "XDG_CACHE_HOME", "HOME"],
                        ".cache",
                    )?,
                    state_dir: xdg(
                        "state directory",
                        &["CHAVEIRO_STATE_DIR", "XDG_STATE_HOME", "HOME"],
                        ".local/state",
                    )?,
                    agent: Endpoint::UnixSocket(runtime_dir.join("agent.sock")),
                    control: Endpoint::UnixSocket(runtime_dir.join("control.sock")),
                    wsl: None,
                })
            }
            System::MacOs => {
                let library =
                    |location: &'static str, tried: &'static [&'static str], folder: &str| {
                        first(location, tried, &["Library", folder, APP])
                    };
                // The socket path has to fit the 104 bytes of `sun_path`, which a path
                // under `$TMPDIR` does not always do.
                let runtime_dir =
                    first("runtime directory", &["CHAVEIRO_RUNTIME_DIR", "HOME"], &[".chaveiro"])?;
                Ok(Self {
                    config_dir: library(
                        "configuration directory",
                        &["CHAVEIRO_CONFIG_DIR", "HOME"],
                        "Application Support",
                    )?,
                    cache_dir: library(
                        "cache directory",
                        &["CHAVEIRO_CACHE_DIR", "HOME"],
                        "Caches",
                    )?,
                    state_dir: library("state directory", &["CHAVEIRO_STATE_DIR", "HOME"], "Logs")?,
                    agent: Endpoint::UnixSocket(runtime_dir.join("agent.sock")),
                    control: Endpoint::UnixSocket(runtime_dir.join("control.sock")),
                    wsl: None,
                })
            }
            System::Windows => {
                // Pipe names are shared by every session on the machine, so each user gets
                // their own.
                let prefix = variable("CHAVEIRO_PIPE_PREFIX")
                    .and_then(|value| value.into_string().ok())
                    .map(|value| pipe_name_part(&value))
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| format!("{APP}-{}", pipe_name_part(user_id)));
                Ok(Self {
                    config_dir: first(
                        "configuration directory",
                        &["CHAVEIRO_CONFIG_DIR", "APPDATA"],
                        &[APP],
                    )?,
                    cache_dir: first(
                        "cache directory",
                        &["CHAVEIRO_CACHE_DIR", "LOCALAPPDATA"],
                        &[APP, "cache"],
                    )?,
                    state_dir: first(
                        "state directory",
                        &["CHAVEIRO_STATE_DIR", "LOCALAPPDATA"],
                        &[APP],
                    )?,
                    agent: Endpoint::NamedPipe(format!("{prefix}-agent")),
                    control: Endpoint::NamedPipe(format!("{prefix}-control")),
                    wsl: Some(Endpoint::NamedPipe(format!("{prefix}-wsl"))),
                })
            }
        }
    }

    /// The configuration file.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// The audit log.
    #[must_use]
    pub fn audit_log(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }
}

/// Whether `path` is absolute on `system`, whatever system this code runs on.
fn is_absolute_for(system: System, path: &Path) -> bool {
    let Some(text) = path.to_str() else { return path.is_absolute() };
    match system {
        System::Linux | System::MacOs => text.starts_with('/'),
        System::Windows => {
            let bytes = text.as_bytes();
            let drive = bytes.len() >= 3
                && bytes.first().is_some_and(u8::is_ascii_alphabetic)
                && bytes.get(1) == Some(&b':')
                && matches!(bytes.get(2), Some(b'\\' | b'/'));
            drive || text.starts_with(r"\\")
        }
    }
}

/// Reduces `text` to what is safe inside a pipe name and an `ssh_config` value: lowercase
/// letters, digits, `.`, `_` and `-`.
fn pipe_name_part(text: &str) -> String {
    text.chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .collect()
}

#[cfg(unix)]
fn current_user_id() -> String {
    crate::ipc::effective_user_id().to_string()
}

#[cfg(windows)]
fn current_user_id() -> String {
    std::env::var("USERNAME").unwrap_or_else(|_| "user".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn linux_defaults_follow_xdg_under_home() {
        let paths =
            Paths::resolve(System::Linux, &lookup(&[("HOME", "/home/ana")]), "1000").unwrap();
        assert_eq!(paths.config_dir, Path::new("/home/ana/.config/chaveiro"));
        assert_eq!(paths.cache_dir, Path::new("/home/ana/.cache/chaveiro"));
        assert_eq!(paths.state_dir, Path::new("/home/ana/.local/state/chaveiro"));
        assert_eq!(paths.config_file(), Path::new("/home/ana/.config/chaveiro/config.toml"));
        assert_eq!(paths.audit_log(), Path::new("/home/ana/.local/state/chaveiro/audit.jsonl"));
        // Without a session runtime directory the sockets go to a per-user directory.
        assert_eq!(paths.agent, Endpoint::UnixSocket("/tmp/chaveiro-1000/agent.sock".into()));
        assert_eq!(paths.control, Endpoint::UnixSocket("/tmp/chaveiro-1000/control.sock".into()));
        assert_eq!(paths.wsl, None);
    }

    #[test]
    fn linux_xdg_variables_win_over_home_and_relative_ones_are_ignored() {
        let environment = [
            ("HOME", "/home/ana"),
            ("XDG_CONFIG_HOME", "/etc/xdg-ana"),
            ("XDG_CACHE_HOME", "relative/cache"),
            ("XDG_STATE_HOME", ""),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ];
        let paths = Paths::resolve(System::Linux, &lookup(&environment), "1000").unwrap();
        assert_eq!(paths.config_dir, Path::new("/etc/xdg-ana/chaveiro"));
        assert_eq!(paths.cache_dir, Path::new("/home/ana/.cache/chaveiro"));
        assert_eq!(paths.state_dir, Path::new("/home/ana/.local/state/chaveiro"));
        assert_eq!(paths.agent, Endpoint::UnixSocket("/run/user/1000/chaveiro/agent.sock".into()));
    }

    #[test]
    fn chaveiro_overrides_are_used_exactly_as_given() {
        let environment = [
            ("HOME", "/home/ana"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("CHAVEIRO_CONFIG_DIR", "/srv/c"),
            ("CHAVEIRO_CACHE_DIR", "/srv/k"),
            ("CHAVEIRO_STATE_DIR", "/srv/s"),
            ("CHAVEIRO_RUNTIME_DIR", "/srv/r"),
        ];
        let paths = Paths::resolve(System::Linux, &lookup(&environment), "1000").unwrap();
        assert_eq!(paths.config_dir, Path::new("/srv/c"));
        assert_eq!(paths.cache_dir, Path::new("/srv/k"));
        assert_eq!(paths.state_dir, Path::new("/srv/s"));
        assert_eq!(paths.agent, Endpoint::UnixSocket("/srv/r/agent.sock".into()));
    }

    #[test]
    fn linux_without_home_names_the_variables_it_needs() {
        let error = Paths::resolve(System::Linux, &lookup(&[]), "1000").unwrap_err();
        assert_eq!(error.location, "configuration directory");
        assert_eq!(
            error.to_string(),
            "(configuration directory): expected an absolute path in one of CHAVEIRO_CONFIG_DIR, \
             XDG_CONFIG_HOME, HOME | received: none set"
        );
    }

    #[test]
    fn windows_uses_appdata_and_per_user_pipes() {
        let environment = [
            ("APPDATA", r"C:\Users\Ana\AppData\Roaming"),
            ("LOCALAPPDATA", r"C:\Users\Ana\AppData\Local"),
        ];
        let paths = Paths::resolve(System::Windows, &lookup(&environment), "Ana Souza").unwrap();
        assert_eq!(paths.config_dir, Path::new(r"C:\Users\Ana\AppData\Roaming").join("chaveiro"));
        assert_eq!(paths.state_dir, Path::new(r"C:\Users\Ana\AppData\Local").join("chaveiro"));
        assert_eq!(
            paths.cache_dir,
            Path::new(r"C:\Users\Ana\AppData\Local").join("chaveiro").join("cache")
        );
        assert_eq!(paths.agent, Endpoint::NamedPipe("chaveiro-ana_souza-agent".into()));
        assert_eq!(paths.control, Endpoint::NamedPipe("chaveiro-ana_souza-control".into()));
        assert_eq!(paths.wsl, Some(Endpoint::NamedPipe("chaveiro-ana_souza-wsl".into())));
    }

    #[test]
    fn windows_pipe_prefix_can_be_overridden() {
        let environment = [
            ("APPDATA", r"C:\a"),
            ("LOCALAPPDATA", r"C:\l"),
            ("CHAVEIRO_PIPE_PREFIX", "Test Run/7"),
        ];
        let paths = Paths::resolve(System::Windows, &lookup(&environment), "ana").unwrap();
        assert_eq!(paths.agent, Endpoint::NamedPipe("test_run_7-agent".into()));
    }

    #[test]
    fn windows_ignores_relative_directories() {
        let environment = [("APPDATA", r"AppData\Roaming"), ("LOCALAPPDATA", r"C:\l")];
        let error = Paths::resolve(System::Windows, &lookup(&environment), "ana").unwrap_err();
        assert_eq!(error.tried, ["CHAVEIRO_CONFIG_DIR", "APPDATA"]);
    }

    #[test]
    fn macos_uses_the_library_folders_and_a_short_socket_directory() {
        let paths =
            Paths::resolve(System::MacOs, &lookup(&[("HOME", "/Users/ana")]), "501").unwrap();
        assert_eq!(paths.config_dir, Path::new("/Users/ana/Library/Application Support/chaveiro"));
        assert_eq!(paths.cache_dir, Path::new("/Users/ana/Library/Caches/chaveiro"));
        assert_eq!(paths.state_dir, Path::new("/Users/ana/Library/Logs/chaveiro"));
        assert_eq!(paths.agent, Endpoint::UnixSocket("/Users/ana/.chaveiro/agent.sock".into()));
    }

    #[test]
    fn identity_agent_value_uses_forward_slashes_for_a_pipe() {
        let pipe = Endpoint::NamedPipe("chaveiro-ana-agent".into());
        assert_eq!(pipe.identity_agent(), "//./pipe/chaveiro-ana-agent");
        assert_eq!(pipe.to_string(), r"\\.\pipe\chaveiro-ana-agent");
        let socket = Endpoint::UnixSocket("/run/user/1000/chaveiro/agent.sock".into());
        assert_eq!(socket.identity_agent(), "/run/user/1000/chaveiro/agent.sock");
        assert_eq!(socket.to_string(), "/run/user/1000/chaveiro/agent.sock");
    }

    #[test]
    fn variables_given_in_place_of_the_environment_are_used() {
        let given = [
            ("HOME", "/home/ana"),
            ("APPDATA", r"C:\a"),
            ("LOCALAPPDATA", r"C:\l"),
            ("CHAVEIRO_CONFIG_DIR", if cfg!(windows) { r"C:\given" } else { "/given" }),
            ("CHAVEIRO_PIPE_PREFIX", "sandbox"),
        ];
        let paths = Paths::from_variables(&lookup(&given)).unwrap();
        assert!(paths.config_dir.ends_with("given"), "received: {:?}", paths.config_dir);
        if cfg!(windows) {
            assert_eq!(paths.wsl, Some(Endpoint::NamedPipe("sandbox-wsl".into())));
        }
    }

    #[test]
    fn process_environment_resolves_on_this_machine() {
        let paths = Paths::from_process_environment().unwrap();
        assert!(paths.config_dir.is_absolute(), "received: {:?}", paths.config_dir);
        assert_eq!(System::current() == System::Windows, paths.wsl.is_some());
    }
}
