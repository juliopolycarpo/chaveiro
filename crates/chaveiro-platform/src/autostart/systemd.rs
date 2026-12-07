// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux: a systemd user unit that starts the agent at login.

// Compiled everywhere under test, so the unit text and the escaping are checked on every
// system; only Linux uses it outside tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::AutostartState;

/// The unit's file name, which is also its name for `systemctl`.
pub(crate) const UNIT_NAME: &str = "chaveiro-agent.service";

/// The text of the unit that runs `program`.
///
/// # Errors
///
/// [`io::ErrorKind::InvalidInput`] for a path that is not UTF-8 or holds a control
/// character: a unit file cannot hold either.
pub(crate) fn unit_text(program: &Path) -> io::Result<String> {
    let exec_start = quote_exec_argument(program)?;
    // `default.target` is reached at every login, on every system. `graphical-session.target`
    // would hand the agent the session's display, but a plain window manager and WSL never
    // start it, and `ssh` needs the agent there too. The agent finds the display by itself
    // when a dialog is due.
    Ok(format!(
        "[Unit]
Description=chaveiro SSH agent
Documentation=https://github.com/juliopolycarpo/chaveiro

[Service]
ExecStart={exec_start}
Restart=on-failure
# 2: the command line was not understood. 3: another agent already serves this user.
RestartPreventExitStatus=2 3

[Install]
WantedBy=default.target
"
    ))
}

/// `program` as one argument of `ExecStart=`: in double quotes, with `\` and `"` escaped
/// for the quoting and `%` and `$` doubled so systemd does not expand them.
fn quote_exec_argument(program: &Path) -> io::Result<String> {
    let text =
        program.to_str().filter(|text| !text.chars().any(char::is_control)).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "(agent path): expected UTF-8 text without control characters | received: {}",
                    program.display()
                ),
            )
        })?;
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '\\' | '"' => quoted.push('\\'),
            '%' => quoted.push('%'),
            '$' => quoted.push('$'),
            _ => {}
        }
        quoted.push(character);
    }
    quoted.push('"');
    Ok(quoted)
}

/// The program in the `ExecStart=` line of `unit`, undoing [`quote_exec_argument`]. An
/// unquoted value is read up to the first space.
fn program_in_unit(unit: &str) -> Option<PathBuf> {
    let value = unit.lines().find_map(|line| line.trim().strip_prefix("ExecStart="))?;
    let (quoted, rest) = match value.strip_prefix('"') {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    let mut program = String::new();
    let mut characters = rest.chars();
    while let Some(character) = characters.next() {
        match character {
            '"' if quoted => return Some(PathBuf::from(program)),
            ' ' | '\t' if !quoted => break,
            '\\' if quoted => program.push(characters.next()?),
            '%' | '$' => {
                // A doubled specifier stands for itself.
                let next = characters.next()?;
                if next != character {
                    return None;
                }
                program.push(character);
            }
            _ => program.push(character),
        }
    }
    // A quote that never closes is not a program.
    (!quoted && !program.is_empty()).then(|| PathBuf::from(program))
}

/// Where systemd looks for the user's own units: `$XDG_CONFIG_HOME/systemd/user`, or
/// `~/.config/systemd/user`. Relative values are ignored, as the XDG rules say.
fn unit_directory(variable: &dyn Fn(&str) -> Option<OsString>) -> io::Result<PathBuf> {
    let absolute = |name: &str| variable(name).map(PathBuf::from).filter(|path| path.is_absolute());
    absolute("XDG_CONFIG_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".config")))
        .map(|config| config.join("systemd").join("user"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "(systemd user unit directory): expected an absolute XDG_CONFIG_HOME or HOME \
                 | received: neither",
            )
        })
}

/// What a `systemctl` run printed and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceManagerOutput {
    pub(crate) success: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Runs `systemctl --user` with the given arguments. A trait so tests record the calls
/// instead of changing the user manager.
pub(crate) trait ServiceManager {
    /// # Errors
    ///
    /// The error from starting `systemctl`, such as [`io::ErrorKind::NotFound`].
    fn run(&self, arguments: &[&str]) -> io::Result<ServiceManagerOutput>;
}

/// The real `systemctl --user`.
pub(crate) struct Systemctl;

impl ServiceManager for Systemctl {
    fn run(&self, arguments: &[&str]) -> io::Result<ServiceManagerOutput> {
        let output =
            Command::new("systemctl").arg("--user").args(arguments).output().map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "(systemctl): expected the systemd command on PATH | received: {error}"
                    ),
                )
            })?;
        Ok(ServiceManagerOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Runs `arguments` and fails unless `systemctl` reports success.
fn run_checked(manager: &dyn ServiceManager, arguments: &[&str]) -> io::Result<()> {
    let output = manager.run(arguments)?;
    if output.success {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "(systemctl --user {}): expected success | received: {}",
        arguments.join(" "),
        output.stderr.trim()
    )))
}

/// The agent's user unit: its file and the manager that loads it.
pub(crate) struct SystemdUserUnit<M> {
    unit_file: PathBuf,
    manager: M,
}

impl SystemdUserUnit<Systemctl> {
    /// The unit of the user this process runs as.
    #[cfg(target_os = "linux")]
    pub(crate) fn for_current_user() -> io::Result<Self> {
        let directory = unit_directory(&|name| std::env::var_os(name))?;
        Ok(Self::new(directory.join(UNIT_NAME), Systemctl))
    }
}

impl<M: ServiceManager> SystemdUserUnit<M> {
    pub(crate) fn new(unit_file: PathBuf, manager: M) -> Self {
        Self { unit_file, manager }
    }

    /// Registered when the unit file exists and systemd says it is enabled.
    pub(crate) fn status(&self) -> io::Result<AutostartState> {
        let unit = match fs::read_to_string(&self.unit_file) {
            Ok(unit) => unit,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(AutostartState::NotRegistered);
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "({}): expected a readable unit file | received: {error}",
                        self.unit_file.display()
                    ),
                ));
            }
        };
        // `is-enabled` exits 1 for a disabled unit, so its answer is the printed word. No
        // word at all means systemctl could not ask, such as with no user manager.
        let output = self.manager.run(&["is-enabled", UNIT_NAME])?;
        let answer = output.stdout.trim();
        if answer.is_empty() {
            return Err(io::Error::other(format!(
                "(systemctl --user is-enabled {UNIT_NAME}): expected enabled, disabled or \
                 another state | received: {}",
                output.stderr.trim()
            )));
        }
        if answer != "enabled" {
            return Ok(AutostartState::NotRegistered);
        }
        program_in_unit(&unit).map(|program| AutostartState::Registered { program }).ok_or_else(
            || {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "({}): expected an ExecStart= line with a program | received: none",
                        self.unit_file.display()
                    ),
                )
            },
        )
    }

    /// Writes the unit for `program`, then enables and starts it.
    pub(crate) fn enable(&self, program: &Path) -> io::Result<()> {
        let text = unit_text(program)?;
        let existed = self.unit_file.exists();
        self.write_unit(&text)?;
        let loaded = run_checked(&self.manager, &["daemon-reload"])
            .and_then(|()| run_checked(&self.manager, &["enable", "--now", UNIT_NAME]));
        if let Err(error) = loaded {
            // A unit file nobody could load would read as half a registration. One that was
            // there before stays: the next `enable` replaces it anyway.
            if !existed {
                let _ = fs::remove_file(&self.unit_file);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Disables the unit and removes its file. The running agent keeps running: no
    /// `--now`. Returns false when there was no unit file.
    pub(crate) fn disable(&self) -> io::Result<bool> {
        if !self.unit_file.exists() {
            return Ok(false);
        }
        run_checked(&self.manager, &["disable", UNIT_NAME])?;
        fs::remove_file(&self.unit_file).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "({}): expected to remove the unit file | received: {error}",
                    self.unit_file.display()
                ),
            )
        })?;
        run_checked(&self.manager, &["daemon-reload"])?;
        Ok(true)
    }

    /// Writes the unit file with mode 0644 through a temporary file, so a reader never
    /// sees half of it.
    fn write_unit(&self, text: &str) -> io::Result<()> {
        let describe = |error: io::Error| {
            io::Error::new(
                error.kind(),
                format!(
                    "({}): expected to write the unit file | received: {error}",
                    self.unit_file.display()
                ),
            )
        };
        let directory = self.unit_file.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(directory).map_err(describe)?;
        let temporary = directory.join(format!(".{UNIT_NAME}.tmp"));
        fs::write(&temporary, text).map_err(describe)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).map_err(describe)?;
        }
        fs::rename(&temporary, &self.unit_file).map_err(describe)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// A `systemctl` that records each call and answers from a script: `is-enabled` prints
    /// `is_enabled`, a command listed in `failing` fails, and `missing` makes every call
    /// fail as if the program were not installed.
    #[derive(Default)]
    pub(crate) struct RecordingServiceManager {
        calls: RefCell<Vec<String>>,
        is_enabled: &'static str,
        failing: &'static [&'static str],
        missing: bool,
    }

    impl RecordingServiceManager {
        fn answering_is_enabled(is_enabled: &'static str) -> Self {
            Self { is_enabled, ..Self::default() }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl ServiceManager for &RecordingServiceManager {
        fn run(&self, arguments: &[&str]) -> io::Result<ServiceManagerOutput> {
            if self.missing {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "(systemctl): expected the systemd command on PATH | received: not found",
                ));
            }
            self.calls.borrow_mut().push(arguments.join(" "));
            let command = arguments.first().copied().unwrap_or_default();
            if self.failing.contains(&command) {
                return Ok(ServiceManagerOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: "Failed to connect to bus: No medium found\n".to_owned(),
                });
            }
            let stdout = if command == "is-enabled" {
                format!("{}\n", self.is_enabled)
            } else {
                String::new()
            };
            Ok(ServiceManagerOutput { success: true, stdout, stderr: String::new() })
        }
    }

    /// A fresh directory under the system's temporary directory, removed on drop.
    struct ScratchUnitDirectory(PathBuf);

    impl ScratchUnitDirectory {
        fn new(label: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir()
                .join(format!("chaveiro-systemd-test-{}-{nanos}-{label}", std::process::id()));
            Self(path)
        }

        fn unit_file(&self) -> PathBuf {
            self.0.join("systemd").join("user").join(UNIT_NAME)
        }
    }

    impl Drop for ScratchUnitDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn exec_argument_escapes_what_systemd_would_expand_or_split() {
        let cases = [
            ("/usr/bin/chaveiro-agent", r#""/usr/bin/chaveiro-agent""#),
            ("/opt/my apps/agent", r#""/opt/my apps/agent""#),
            ("/opt/100%/agent", r#""/opt/100%%/agent""#),
            ("/opt/$HOME/agent", r#""/opt/$$HOME/agent""#),
            (r#"/opt/"q"/agent"#, r#""/opt/\"q\"/agent""#),
            (r"/opt/back\slash", r#""/opt/back\\slash""#),
        ];
        for (path, expected) in cases {
            let quoted = quote_exec_argument(Path::new(path)).unwrap();
            assert_eq!(quoted, expected, "(ExecStart for {path:?}): expected {expected}");
            let unit = format!("[Service]\nExecStart={quoted}\n");
            assert_eq!(
                program_in_unit(&unit),
                Some(PathBuf::from(path)),
                "(program read back from {quoted}): expected {path:?}"
            );
        }
    }

    #[test]
    fn exec_argument_refuses_control_characters() {
        let error = quote_exec_argument(Path::new("/opt/a\nb")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("received: /opt/a\nb"), "received: {error}");
    }

    #[test]
    fn program_is_read_from_unquoted_and_refused_from_broken_lines() {
        assert_eq!(
            program_in_unit("ExecStart=/usr/bin/agent --flag"),
            Some(PathBuf::from("/usr/bin/agent"))
        );
        for broken in ["", "[Service]\n", "ExecStart=\"/never/closed", "ExecStart=/a%b"] {
            assert_eq!(program_in_unit(broken), None, "(unit {broken:?}): expected no program");
        }
    }

    #[test]
    fn unit_starts_at_every_login_and_restarts_after_a_failure() {
        let text = unit_text(Path::new("/usr/bin/chaveiro-agent")).unwrap();
        for line in [
            "ExecStart=\"/usr/bin/chaveiro-agent\"",
            "Restart=on-failure",
            "RestartPreventExitStatus=2 3",
            "WantedBy=default.target",
            "Documentation=https://github.com/juliopolycarpo/chaveiro",
        ] {
            assert!(
                text.lines().any(|candidate| candidate == line),
                "(unit text): expected the line {line} | received: {text}"
            );
        }
        // A session without `graphical-session.target` must not keep the agent from starting.
        assert!(
            !text.contains("graphical-session.target"),
            "(unit text): expected no tie to the graphical session | received: {text}"
        );
    }

    #[test]
    fn unit_directory_prefers_xdg_config_home_and_ignores_relative_values() {
        type Variables<'a> = &'a [(&'a str, &'a str)];
        let cases: [(Variables<'_>, Option<&str>); 4] = [
            (&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")], Some("/x/systemd/user")),
            (&[("XDG_CONFIG_HOME", "relative"), ("HOME", "/h")], Some("/h/.config/systemd/user")),
            (&[("HOME", "/h")], Some("/h/.config/systemd/user")),
            (&[("HOME", "")], None),
        ];
        for (variables, expected) in cases {
            let lookup = |name: &str| {
                variables.iter().find(|(key, _)| *key == name).map(|(_, value)| value.into())
            };
            let result = unit_directory(&lookup);
            // `is_absolute` on Windows wants a drive, so compare only where `/x` is absolute.
            if cfg!(unix) {
                assert_eq!(
                    result.as_ref().ok(),
                    expected.map(PathBuf::from).as_ref(),
                    "(unit directory for {variables:?}): expected {expected:?} | received: {result:?}"
                );
            } else if expected.is_none() {
                assert!(result.is_err(), "(unit directory for {variables:?}): expected an error");
            }
        }
    }

    #[test]
    fn enable_writes_the_unit_then_reloads_and_starts_it() {
        let scratch = ScratchUnitDirectory::new("enable");
        let manager = RecordingServiceManager::answering_is_enabled("enabled");
        let unit = SystemdUserUnit::new(scratch.unit_file(), &manager);
        assert_eq!(unit.status().unwrap(), AutostartState::NotRegistered);

        unit.enable(Path::new("/opt/chaveiro/chaveiro-agent")).unwrap();
        assert_eq!(
            manager.calls(),
            ["daemon-reload", "enable --now chaveiro-agent.service"],
            "(systemctl calls of enable): expected a reload, then enable --now"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(scratch.unit_file()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "(unit file mode): expected 0644 | received: {mode:o}");
        }
        assert_eq!(
            unit.status().unwrap(),
            AutostartState::Registered { program: PathBuf::from("/opt/chaveiro/chaveiro-agent") }
        );
    }

    #[test]
    fn a_unit_systemd_calls_disabled_is_not_registered() {
        let scratch = ScratchUnitDirectory::new("disabled");
        let manager = RecordingServiceManager::answering_is_enabled("disabled");
        let unit = SystemdUserUnit::new(scratch.unit_file(), &manager);
        unit.enable(Path::new("/opt/agent")).unwrap();
        assert_eq!(unit.status().unwrap(), AutostartState::NotRegistered);
    }

    #[test]
    fn disable_keeps_the_agent_running_and_removes_the_unit() {
        let scratch = ScratchUnitDirectory::new("disable");
        let manager = RecordingServiceManager::answering_is_enabled("enabled");
        let unit = SystemdUserUnit::new(scratch.unit_file(), &manager);
        assert!(!unit.disable().unwrap(), "(disable with no unit): expected false");
        assert!(manager.calls().is_empty(), "(disable with no unit): expected no systemctl call");

        unit.enable(Path::new("/opt/agent")).unwrap();
        assert!(unit.disable().unwrap(), "(disable of an enabled unit): expected true");
        assert_eq!(
            manager.calls()[2..],
            ["disable chaveiro-agent.service", "daemon-reload"],
            "(systemctl calls of disable): expected disable without --now, then a reload"
        );
        assert!(!scratch.unit_file().exists(), "(unit file after disable): expected none");
        assert_eq!(unit.status().unwrap(), AutostartState::NotRegistered);
    }

    #[test]
    fn missing_systemctl_leaves_no_unit_behind() {
        let scratch = ScratchUnitDirectory::new("missing");
        let manager = RecordingServiceManager { missing: true, ..Default::default() };
        let unit = SystemdUserUnit::new(scratch.unit_file(), &manager);
        let error = unit.enable(Path::new("/opt/agent")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "received: {error}");
        assert!(error.to_string().contains("expected the systemd command"), "received: {error}");
        assert!(!scratch.unit_file().exists(), "(unit file after a failed enable): expected none");
    }

    #[test]
    fn no_user_manager_is_named_in_the_error() {
        let scratch = ScratchUnitDirectory::new("no-manager");
        let manager = RecordingServiceManager {
            failing: &["daemon-reload", "is-enabled"],
            ..Default::default()
        };
        let unit = SystemdUserUnit::new(scratch.unit_file(), &manager);
        let error = unit.enable(Path::new("/opt/agent")).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(systemctl --user daemon-reload): expected success | received: Failed to connect \
             to bus: No medium found"
        );
        assert!(!scratch.unit_file().exists(), "(unit file after a failed enable): expected none");

        // A unit left by hand, with no manager to ask, is an error rather than a guess.
        fs::create_dir_all(scratch.unit_file().parent().unwrap()).unwrap();
        fs::write(scratch.unit_file(), unit_text(Path::new("/opt/agent")).unwrap()).unwrap();
        let error = unit.status().unwrap_err();
        assert!(error.to_string().contains("received: Failed to connect"), "received: {error}");
    }
}
