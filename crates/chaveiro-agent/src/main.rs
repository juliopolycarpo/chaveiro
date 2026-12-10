// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-agent` executable.

// A release build on Windows has no console: it starts at logon and must not open a
// window. A debug build keeps one, so its log is visible while developing.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::process::ExitCode;

use chaveiro_agent::arguments::{self, Invocation};
use chaveiro_agent::daemon::{self, Daemon, Options, StartError, StopReason};
use chaveiro_agent::{diagnostics, hardening};
use chaveiro_platform::paths::Paths;
use chaveiro_platform::termination;

/// Exit status for a command line that was not understood.
const EXIT_USAGE: u8 = 2;
/// Exit status when another daemon is already serving this user.
const EXIT_ALREADY_RUNNING: u8 = 3;

fn main() -> ExitCode {
    let config_file = match arguments::parse(std::env::args_os().skip(1)) {
        Ok(Invocation::Run { config_file }) => config_file,
        Ok(Invocation::Help) => {
            print!("{}", arguments::USAGE);
            return ExitCode::SUCCESS;
        }
        Ok(Invocation::Version) => {
            println!("chaveiro-agent {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("{message}\n\n{}", arguments::USAGE);
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let paths = match Paths::from_process_environment() {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = diagnostics::log_to_file(&paths.state_dir.join("agent.log")) {
        diagnostics::warning(format_args!("no log file: {error}"));
    }
    // Before any key is read: the measures protect only what comes after them.
    hardening::harden_process();
    let Some(home) = std::env::home_dir() else {
        diagnostics::error(format_args!(
            "(home directory): expected one for this user | received: none"
        ));
        return ExitCode::FAILURE;
    };

    if let Some(file) = &config_file
        && let Err(error) = daemon::require_config_file(file)
    {
        diagnostics::error(format_args!("{error}"));
        return ExitCode::FAILURE;
    }
    let options =
        Options { config_file: config_file.unwrap_or_else(|| paths.config_file()), paths, home };
    match Daemon::start(&options) {
        Ok(daemon) => {
            // SIGTERM, Ctrl+C or a closing console end the daemon the way `chaveiro stop`
            // does: keys wiped, sockets removed.
            let stopper = daemon.stopper();
            let listening = termination::on_termination(move |termination| {
                stopper.stop(StopReason::Terminated(termination));
            });
            if let Err(error) = listening {
                diagnostics::warning(format_args!(
                    "a request to terminate will end the daemon without clean-up: {error}"
                ));
            }
            match daemon.wait() {
                reason @ (StopReason::Requested | StopReason::Terminated(_)) => {
                    diagnostics::info(format_args!("stopping: {reason}"));
                    ExitCode::SUCCESS
                }
                reason @ StopReason::ListenerFailed { .. } => {
                    diagnostics::error(format_args!("stopping: {reason}"));
                    ExitCode::FAILURE
                }
            }
        }
        Err(error @ StartError::AlreadyRunning(_)) => {
            diagnostics::info(format_args!("{error}"));
            ExitCode::from(EXIT_ALREADY_RUNNING)
        }
        Err(error) => {
            diagnostics::error(format_args!("{error}"));
            ExitCode::FAILURE
        }
    }
}
