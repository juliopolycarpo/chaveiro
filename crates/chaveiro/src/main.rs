// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro` executable.

#![forbid(unsafe_code)]

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;

use chaveiro::api_key_input::{ApiKeyInput, read_api_key_from_terminal, read_api_key_lines};
use chaveiro::cli::{self, Command, PasswordSource, QuickUnlockAction};
use chaveiro::password_input::{read_hidden_value, read_new_password, read_password_line};
use chaveiro::quick_unlock_input::{confirm_quick_unlock, warning_text};
use chaveiro::render::{self, Style};
use chaveiro::terminal_prompt::TerminalPrompter;
use chaveiro::{autostart, force_stop, hardening, run};
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::{Paths, System};
use chaveiro_platform::terminal::{self, ControllingTerminal};
use chaveiro_platform::termination::on_termination;
use chaveiro_proto::{
    AnswerDeadline, Client, DaemonGaveUp, SecretText, TerminalAnswer, TerminalAsk, VaultQuickUnlock,
};

/// Exit status for a command line that was not understood.
const EXIT_USAGE: u8 = 2;
/// Exit status when the agent is not running.
const EXIT_NOT_RUNNING: u8 = 3;
/// Exit status after Ctrl+C or another request to end, as shells report `SIGINT`.
const EXIT_INTERRUPTED: u8 = 130;

/// The terminal to answer the agent in, when `command` may be asked something and the
/// program has a controlling terminal. Standard input does not matter: it may be a pipe.
fn terminal_for(command: &Command) -> Option<TerminalPrompter<ControllingTerminal>> {
    if !run::may_ask_for_a_secret(command) {
        return None;
    }
    let device = ControllingTerminal::open().ok()?;
    // Ctrl+C at a prompt ends the program from another thread, with echo still off:
    // turn it back on first. Without that guarantee the terminal is not used at all.
    on_termination(|_| {
        terminal::restore_after_termination();
        eprintln!();
        std::process::exit(i32::from(EXIT_INTERRUPTED));
    })
    .ok()?;
    Some(TerminalPrompter::new(device))
}

/// The personal API key: typed without echo when standard input is a terminal, otherwise
/// two lines of standard input, so that a script can pipe it from a file.
fn read_api_key() -> Result<ApiKeyInput, String> {
    if !io::stdin().is_terminal() {
        return read_api_key_lines(&mut io::stdin().lock());
    }
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!("(terminal): expected one to type the API key in | received: {error}")
    })?;
    read_api_key_from_terminal(&mut device)
}

/// The password of a login to write, for `item`: the first line of standard input, or
/// typed twice without echo at the controlling terminal.
fn read_password(source: PasswordSource, item: &str) -> Result<SecretText, String> {
    if source == PasswordSource::Stdin {
        return read_password_line(&mut io::stdin().lock());
    }
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!(
            "(terminal): expected one to type the password in | received: {error}; give it \
             with --password-stdin, or make one with --generate"
        )
    })?;
    read_new_password(&mut device, item)
}

/// A secret option given without its value, typed once without echo at the controlling
/// terminal after `prompt`.
fn read_hidden(prompt: &str, what: &str) -> Result<SecretText, String> {
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!("(terminal): expected one to type the {what} in | received: {error}")
    })?;
    read_hidden_value(&mut device, prompt, what)
}

/// The passphrase of a key file to import, typed once without echo at the controlling
/// terminal after `prompt`.
fn read_key_passphrase(prompt: &str, what: &str) -> Result<SecretText, String> {
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!(
            "(terminal): expected one to type the {what} of the key file in | received: {error}"
        )
    })?;
    read_hidden_value(&mut device, prompt, what)
}

/// Shows what quick unlock gives up and asks at the controlling terminal; with `--yes`, only
/// shows it, on standard error.
fn confirm_quick_unlock_here(held: &VaultQuickUnlock, yes: bool) -> Result<bool, String> {
    if yes {
        eprint!("{}", warning_text(held));
        return Ok(true);
    }
    let mut device = ControllingTerminal::open().map_err(|error| {
        format!(
            "(terminal): expected one to ask whether to turn quick unlock on | received: \
             {error}; add --yes to turn it on without asking here"
        )
    })?;
    confirm_quick_unlock(&mut device, held)
}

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
    // The master password, a passphrase, a key or a released field passes through this
    // process: keep it out of dumps and swap, and out of the reach of the user's other
    // programs, before any of it is typed or read. Best effort, as for the agent.
    let _hardening = hardening::harden_for(&command);
    match command {
        Command::Help => return print(cli::USAGE),
        Command::Version => return print(&format!("chaveiro {}\n", env!("CARGO_PKG_VERSION"))),
        // Made here: no agent is needed, and the password crosses no channel.
        Command::VaultGenerate { rules } => {
            return match run::generate_password(&rules) {
                Ok(password) => print(&run::secret_line(&password)),
                Err(failure) => {
                    eprintln!("chaveiro: {failure}");
                    ExitCode::FAILURE
                }
            };
        }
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
    if command == Command::ForceStop {
        let access = match std::env::current_exe() {
            Ok(executable) => force_stop::ControlChannelAccess {
                control: paths.control.clone(),
                agent_program: autostart::agent_path_beside(&executable),
            },
            Err(error) => {
                eprintln!("chaveiro: (current executable): expected its path | received: {error}");
                return ExitCode::FAILURE;
            }
        };
        let waits = force_stop::FORCE_STOP_WAITS;
        return match force_stop::force_stop(&access, &waits) {
            Ok(outcome) => print(&force_stop::render_force_stop(&outcome, &waits)),
            Err(message) => {
                eprintln!("chaveiro: {message}");
                ExitCode::FAILURE
            }
        };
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
            let system = System::current();
            let variable = render::endpoint_variable(system);
            let in_this_shell = std::env::var(variable).ok().filter(|value| !value.is_empty());
            eprintln!(
                "chaveiro: {}",
                render::agent_not_running(
                    system,
                    &paths.control,
                    // The agent's own file name: `chaveiro-agent` writes it in the state directory.
                    &paths.state_dir.join("agent.log"),
                    in_this_shell.as_deref().map(|value| (variable, value)),
                )
            );
            return ExitCode::from(EXIT_NOT_RUNNING);
        }
        Err(error) if error.kind() == io::ErrorKind::TimedOut => {
            eprintln!("chaveiro: {error}; if the agent hangs, `chaveiro stop --force` ends it");
            return ExitCode::FAILURE;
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
    let mut prompter = terminal_for(&command);
    let has_terminal = prompter.is_some();
    let mut answer = |ask: &TerminalAsk, gave_up: DaemonGaveUp<'_>| {
        prompter.as_mut().map_or(TerminalAnswer::Refused, |prompter| prompter.answer(ask, gave_up))
    };
    // The agent sends nothing while it waits for an answer: input, or a hang-up, means it
    // stopped waiting.
    let input_pending = |stream: &Stream| stream.input_waiting() || stream.peer_has_hung_up();
    let terminal = has_terminal
        .then_some(run::TerminalAnswerer { input_pending: &input_pending, answer: &mut answer });
    // A hung agent takes the connection and never answers: give up on a late answer.
    let interrupter = match stream.interrupter() {
        Ok(interrupter) => interrupter,
        Err(error) => {
            eprintln!(
                "chaveiro: (control connection {}): expected a way to bound the wait for the \
                 agent | received: {error}",
                paths.control
            );
            return ExitCode::FAILURE;
        }
    };
    let deadline = AnswerDeadline::new(paths.control.to_string(), move || interrupter.interrupt());
    let mut client = Client::with_answer_deadline(stream, deadline);
    if command == Command::Reload {
        // Only for a file that reads: otherwise no dialog opens and the notice misleads.
        // The file is the one the agent says it reads, which `--config` may have moved.
        match run::reload_notice_wanted(&mut client) {
            Ok(true) => notice(run::RELOAD_NOTICE),
            Ok(false) => {}
            Err(failure) => {
                eprintln!("chaveiro: {failure}");
                return ExitCode::FAILURE;
            }
        }
        return match run::reload(&mut client, style) {
            // The report is the answer; the status says whether it is a clean one.
            Ok(reloaded) => {
                let printed = print(&reloaded.report);
                if reloaded.problems_left { ExitCode::FAILURE } else { printed }
            }
            Err(failure) => {
                eprintln!("chaveiro: {failure}");
                ExitCode::FAILURE
            }
        };
    }
    let outcome = match command {
        Command::VaultLoginApiKey { accept_kdf_change } => run::login_with_api_key(
            &mut client,
            accept_kdf_change,
            &mut read_api_key,
            &mut notice,
            terminal,
        ),
        Command::VaultAdd { .. }
        | Command::VaultEdit { .. }
        | Command::VaultAddItem { .. }
        | Command::VaultEditItem { .. }
        | Command::VaultRm { .. }
        | Command::VaultRestore { .. } => run::write_to_vault(
            &command,
            &mut client,
            &mut read_password,
            &mut read_hidden,
            &mut notice,
            terminal,
        ),
        Command::VaultQuickUnlock(QuickUnlockAction::Enable { yes }) => run::enable_quick_unlock(
            &mut client,
            &mut |held| confirm_quick_unlock_here(held, yes),
            &mut notice,
        ),
        Command::SshNew { .. } | Command::SshImport { .. } => run::create_ssh_key(
            &command,
            &mut client,
            &mut read_key_passphrase,
            &mut notice,
            terminal,
        ),
        _ => run::execute(&command, &mut client, style, &mut notice, terminal),
    };
    match outcome {
        Ok(text) => print(&text),
        Err(failure) => {
            eprintln!("chaveiro: {failure}");
            ExitCode::FAILURE
        }
    }
}
