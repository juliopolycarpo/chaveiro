// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro-wsl` executable: the listener when built for Linux, the relay when built
//! for Windows.

use std::process::ExitCode;

use chaveiro_wsl::arguments::{self, Invocation, Options, Role};

/// Exit status for a command line that was not understood.
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let role = Role::current();
    let options = match arguments::parse(role, std::env::args_os().skip(1)) {
        Ok(Invocation::Run(options)) => options,
        Ok(Invocation::Help) => {
            print!("{}", role.usage());
            return ExitCode::SUCCESS;
        }
        Ok(Invocation::Version) => {
            println!("chaveiro-wsl {} ({role})", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("{message}\n\n{}", role.usage());
            return ExitCode::from(EXIT_USAGE);
        }
    };
    run(options)
}

/// The relay: carries the link on standard input and output to the agent's WSL pipe.
#[cfg(windows)]
fn run(options: Options) -> ExitCode {
    use std::sync::Arc;

    use chaveiro_platform::ipc::Stream;
    use chaveiro_platform::paths::Paths;
    use chaveiro_wsl::diagnostics;
    use chaveiro_wsl::relay::{Connector, run_relay};

    // Variables do not cross from WSL into a Windows program, so a sandboxed agent's
    // prefix comes on the command line.
    let pipe_prefix = options.pipe_prefix;
    let paths = Paths::from_variables(&|name| match &pipe_prefix {
        Some(prefix) if name == "CHAVEIRO_PIPE_PREFIX" => Some(prefix.into()),
        _ => std::env::var_os(name),
    });
    let endpoint = match paths.map(|paths| paths.wsl) {
        Ok(Some(endpoint)) => endpoint,
        Ok(None) => {
            diagnostics::error(format_args!(
                "(agent's WSL pipe): expected one on Windows | received: none"
            ));
            return ExitCode::FAILURE;
        }
        Err(error) => {
            diagnostics::error(format_args!("{error}"));
            return ExitCode::FAILURE;
        }
    };
    let connect: Arc<Connector> = Arc::new(move || Stream::connect(&endpoint));
    match run_relay(std::io::stdin().lock(), std::io::stdout(), connect) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            diagnostics::error(format_args!("{error}"));
            ExitCode::FAILURE
        }
    }
}

/// The listener: serves `ssh` on a socket until asked to stop.
#[cfg(not(windows))]
fn run(options: Options) -> ExitCode {
    use std::ffi::OsString;
    use std::sync::mpsc;
    use std::{fs, io, thread};

    use chaveiro_platform::ipc::Listener;
    use chaveiro_platform::paths::{Endpoint, Paths};
    use chaveiro_platform::termination;
    use chaveiro_wsl::child::start_child_relay;
    use chaveiro_wsl::diagnostics;
    use chaveiro_wsl::listener::{Bridge, serve_clients};

    /// Exit status when something already listens on the socket.
    const EXIT_ALREADY_RUNNING: u8 = 3;

    let relay =
        match arguments::relay_program(options.relay, std::env::var_os("CHAVEIRO_WSL_RELAY")) {
            Ok(relay) => relay,
            Err(message) => {
                eprintln!("{message}\n\n{}", Role::Listener.usage());
                return ExitCode::from(EXIT_USAGE);
            }
        };
    let socket = match options.socket {
        Some(socket) => socket,
        None => match Paths::from_process_environment().map(|paths| paths.agent) {
            Ok(Endpoint::UnixSocket(socket)) => socket,
            Ok(other) => {
                diagnostics::error(format_args!(
                    "(socket): expected a Unix socket path | received: {other}"
                ));
                return ExitCode::FAILURE;
            }
            Err(error) => {
                diagnostics::error(format_args!("{error}"));
                return ExitCode::FAILURE;
            }
        },
    };
    let endpoint = Endpoint::UnixSocket(socket.clone());
    let listener = match Listener::bind(&endpoint) {
        Ok(listener) => listener,
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            diagnostics::error(format_args!(
                "(socket {endpoint}): expected it free | received: something listens there, \
                 another chaveiro-wsl or a chaveiro-agent of this distribution"
            ));
            return ExitCode::from(EXIT_ALREADY_RUNNING);
        }
        Err(error) => {
            diagnostics::error(format_args!(
                "(socket {endpoint}): expected to listen | received: {error}"
            ));
            return ExitCode::FAILURE;
        }
    };

    let mut relay_arguments: Vec<OsString> = Vec::new();
    if let Some(prefix) = options.pipe_prefix {
        relay_arguments.extend(["--pipe-prefix".into(), prefix.into()]);
    }
    let distribution = std::env::var("WSL_DISTRO_NAME").ok().filter(|name| !name.is_empty());
    let relay_program = relay.clone();
    let bridge = Bridge::new(
        Box::new(move || start_child_relay(&relay_program, &relay_arguments)),
        distribution,
        Box::new(|line| diagnostics::warning(format_args!("{line}"))),
    );
    if let Err(error) = bridge.start() {
        diagnostics::error(format_args!(
            "(relay {}): expected it to start | received: {error}",
            relay.display()
        ));
        let _ = fs::remove_file(&socket);
        return ExitCode::FAILURE;
    }

    let (stop, stopped) = mpsc::channel::<String>();
    let on_signal = stop.clone();
    if let Err(error) = termination::on_termination(move |termination| {
        let _ = on_signal.send(termination.to_string());
    }) {
        diagnostics::warning(format_args!(
            "a request to terminate will leave the socket behind: {error}"
        ));
    }
    let serving = std::sync::Arc::clone(&bridge);
    let accepting = thread::Builder::new().name("wsl-accept".to_owned()).spawn(move || {
        let error = serve_clients(&listener, &serving);
        let _ =
            stop.send(format!("(socket): expected to keep accepting clients | received: {error}"));
    });
    if let Err(error) = accepting {
        diagnostics::error(format_args!("(thread): expected it to start | received: {error}"));
        return ExitCode::FAILURE;
    }
    diagnostics::info(format_args!(
        "listening on {endpoint}, relaying through {}",
        relay.display()
    ));

    let reason = stopped.recv().unwrap_or_else(|_| "every sender is gone".to_owned());
    diagnostics::info(format_args!("stopping: {reason}"));
    bridge.stop();
    // The listener is still blocked accepting on its thread and is never dropped, so the
    // socket is removed here. Nothing else can have bound the path while it listened.
    let _ = fs::remove_file(&socket);
    ExitCode::SUCCESS
}
