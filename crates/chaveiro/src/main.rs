// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro` executable.

#![forbid(unsafe_code)]

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use chaveiro::cli::{self, Command};
use chaveiro::render::{self, Style};
use chaveiro::{autostart, run};
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::Paths;
use chaveiro_proto::Client;

/// Exit status for a command line that was not understood.
const EXIT_USAGE: u8 = 2;
/// Exit status when the agent is not running.
const EXIT_NOT_RUNNING: u8 = 3;

/// Colors when a person is reading: a terminal, and no `NO_COLOR` (<https://no-color.org>).
/// The classic Windows console shows escape sequences as text unless a program switches
/// it over, so there colors wait for a terminal that announces itself.
fn style_for_stdout() -> Style {
    let wanted = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let understood = !cfg!(windows)
        || ["WT_SESSION", "TERM", "TERM_PROGRAM"]
            .iter()
            .any(|variable| std::env::var_os(variable).is_some());
    Style { color: wanted && understood }
}

/// Prints `text`. A reader that went away (`chaveiro log | head`) is not an error.
fn print(text: &str) -> ExitCode {
    match io::stdout().write_all(text.as_bytes()).and_then(|()| io::stdout().flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("chaveiro: (standard output): expected to write | received: {error}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let command = match cli::parse(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("chaveiro: {message}\n\nRun `chaveiro --help` for the commands.");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match command {
        Command::Help => return print(cli::USAGE),
        Command::Version => return print(&format!("chaveiro {}\n", env!("CARGO_PKG_VERSION"))),
        _ => {}
    }

    let paths = match Paths::from_process_environment() {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("chaveiro: {error}");
            return ExitCode::FAILURE;
        }
    };
    let style = style_for_stdout();
    if command == Command::SshSetup {
        return print(&render::ssh_setup(style, &paths.agent));
    }
    if let Command::Autostart(action) = command {
        return match autostart::execute(action, &paths.control) {
            Ok(text) => print(&text),
            Err(message) => {
                eprintln!("chaveiro: {message}");
                ExitCode::FAILURE
            }
        };
    }

    let stream = match Stream::connect(&paths.control) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            if command == Command::Stop {
                return print("The agent is not running.\n");
            }
            eprintln!(
                "chaveiro: the agent is not running (nothing listens on {}).\nStart it with `chaveiro-agent`.",
                paths.control
            );
            return ExitCode::from(EXIT_NOT_RUNNING);
        }
        Err(error) => {
            eprintln!(
                "chaveiro: (control endpoint {}): expected to connect | received: {error}",
                paths.control
            );
            return ExitCode::FAILURE;
        }
    };
    // What to read on the side goes to stderr: stdout is the command's answer, which for
    // `vault get` is a value meant for a pipe.
    let mut notice = |text: &str| eprintln!("{text}");
    match run::execute(&command, &mut Client::new(stream), style, &mut notice) {
        Ok(text) => print(&text),
        Err(failure) => {
            eprintln!("chaveiro: {failure}");
            ExitCode::FAILURE
        }
    }
}
