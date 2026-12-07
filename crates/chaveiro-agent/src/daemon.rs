// SPDX-License-Identifier: GPL-3.0-or-later

//! Putting the daemon together: configuration, keys, listeners, timers and session events.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use chaveiro_core::config::{Config, ConfigErrors, expand_home};
use chaveiro_core::policy::RelockEvent;
use chaveiro_platform::ipc::Listener;
use chaveiro_platform::paths::{Endpoint, Paths};
use chaveiro_platform::termination::Termination;
use chaveiro_session::{SessionEvent, SessionMonitor};
use chaveiro_ssh::agent::{Agent, AgentSettings, Approver, SystemClock};
use chaveiro_ssh::hosts::KnownHostsFiles;
use chaveiro_ssh::origin::Transport;

use crate::audit_log::{AuditLimits, AuditLog};
use crate::control::serve_control;
use crate::diagnostics;
use crate::keys::{KeyProblem, forwarded_host_candidates, known_hosts_paths, load_file_keys};
use crate::prompter::ProcessApprover;
use crate::server::serve;

/// What the daemon needs to know to start.
#[derive(Debug, Clone)]
pub struct Options {
    /// Where everything lives.
    pub paths: Paths,
    /// The configuration file. A missing file is an empty configuration.
    pub config_file: PathBuf,
    /// The user's home directory, for `~` in the configuration and for `~/.ssh`.
    pub home: PathBuf,
}

/// Why the daemon did not start.
#[derive(Debug)]
pub enum StartError {
    /// The configuration file exists and cannot be read.
    ConfigUnreadable {
        /// The file.
        path: PathBuf,
        /// The underlying error.
        error: io::Error,
    },
    /// The configuration file has problems. Nothing is served from a configuration that is
    /// only partly understood.
    ConfigInvalid {
        /// The file.
        path: PathBuf,
        /// Every problem found.
        errors: ConfigErrors,
    },
    /// Another daemon of this user is already listening.
    AlreadyRunning(Endpoint),
    /// An endpoint could not be opened.
    Listen {
        /// The endpoint.
        endpoint: Endpoint,
        /// The underlying error.
        error: io::Error,
    },
    /// The audit log could not be opened. The daemon does not sign what it cannot record.
    AuditLog {
        /// The log file.
        path: PathBuf,
        /// The underlying error.
        error: io::Error,
    },
    /// A thread could not be started.
    Thread(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigUnreadable { path, error } => {
                write!(
                    f,
                    "(configuration {}): expected a readable file | received: {error}",
                    path.display()
                )
            }
            Self::ConfigInvalid { path, errors } => {
                write!(f, "the configuration {} has problems:\n{errors}", path.display())
            }
            Self::AlreadyRunning(endpoint) => {
                write!(
                    f,
                    "(agent endpoint {endpoint}): expected it to be free | received: a chaveiro agent is already running"
                )
            }
            Self::Listen { endpoint, error } => {
                write!(f, "(endpoint {endpoint}): expected to listen | received: {error}")
            }
            Self::AuditLog { path, error } => {
                write!(
                    f,
                    "(audit log {}): expected a writable file | received: {error}",
                    path.display()
                )
            }
            Self::Thread(error) => write!(f, "(thread): expected it to start | received: {error}"),
        }
    }
}

impl std::error::Error for StartError {}

/// Why a running daemon ended.
#[derive(Debug)]
pub enum StopReason {
    /// A client asked for it over the control channel.
    Requested,
    /// The system asked the process to end: a signal, Ctrl+C, a closing console.
    Terminated(Termination),
    /// A listener can no longer accept connections.
    ListenerFailed {
        /// Which listener.
        listener: &'static str,
        /// The underlying error.
        error: io::Error,
    },
}

impl fmt::Display for StopReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Requested => f.write_str("stop requested over the control channel"),
            Self::Terminated(termination) => write!(f, "{termination}"),
            Self::ListenerFailed { listener, error } => {
                write!(
                    f,
                    "({listener}): expected to keep accepting connections | received: {error}"
                )
            }
        }
    }
}

/// What a running daemon is made of. The control channel works on this.
pub(crate) struct DaemonState {
    pub(crate) options: Options,
    pub(crate) agent: Arc<Agent>,
    pub(crate) audit: Arc<AuditLog>,
    hosts: Arc<KnownHostsFiles>,
    /// The prompter program in use. It is fixed at start.
    pub(crate) prompter: PathBuf,
    problems: Mutex<Vec<KeyProblem>>,
    pub(crate) started: SystemTime,
    started_at: Instant,
    stop: Mutex<mpsc::Sender<StopReason>>,
}

impl DaemonState {
    /// Keys of the configuration that are not served, and why.
    pub(crate) fn problems(&self) -> Vec<KeyProblem> {
        self.problems.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// How long the daemon has been running.
    pub(crate) fn uptime(&self) -> Duration {
        self.started_at.elapsed()
    }

    /// Asks [`Daemon::wait`] to return.
    pub(crate) fn request_stop(&self, reason: StopReason) {
        // The receiver is gone only when the daemon is already stopping.
        let _ = self.stop.lock().unwrap_or_else(PoisonError::into_inner).send(reason);
    }

    /// Reads the configuration again and applies it. Returns how many keys are served.
    ///
    /// A configuration with problems changes nothing: the daemon keeps serving with the
    /// one it has.
    pub(crate) fn reload(&self) -> Result<usize, StartError> {
        let config = read_configuration(&self.options.config_file)?;
        let served = self.apply(&config);
        let configured = prompter_program(&config, &self.options.home);
        if configured != self.prompter {
            self.problems.lock().unwrap_or_else(PoisonError::into_inner).push(KeyProblem {
                name: "agent.prompter".to_owned(),
                message: format!(
                    "changed to {}; the daemon keeps using {} until it is restarted",
                    configured.display(),
                    self.prompter.display()
                ),
            });
        }
        Ok(served)
    }

    /// Makes `config` the configuration in effect. Returns how many keys are served.
    fn apply(&self, config: &Config) -> usize {
        self.agent.set_settings(AgentSettings {
            prompt_timeout: config.agent.prompt_timeout,
            burst: config.agent.burst,
        });
        self.hosts.set_extra_candidates(forwarded_host_candidates(config));

        let loaded = load_file_keys(config, &self.options.home);
        for problem in &loaded.problems {
            diagnostics::warning(format_args!(
                "key \"{}\" is not served: {}",
                problem.name, problem.message
            ));
        }
        let served = loaded.entries.len();
        diagnostics::info(format_args!("serving {served} key(s) on {}", self.options.paths.agent));
        // A key that is in both sets stays unlocked, unless its new policy forbids it.
        self.agent.replace_keys(loaded.entries);
        *self.problems.lock().unwrap_or_else(PoisonError::into_inner) = loaded.problems;
        served
    }
}

/// Stops a running daemon from another thread. See [`Daemon::stopper`].
#[derive(Clone)]
pub struct Stopper {
    state: Arc<DaemonState>,
}

impl Stopper {
    /// Asks [`Daemon::wait`] to clean up and return `reason`. Later calls change nothing:
    /// the first reason is the one reported.
    pub fn stop(&self, reason: StopReason) {
        self.state.request_stop(reason);
    }
}

impl fmt::Debug for Stopper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stopper").finish_non_exhaustive()
    }
}

/// A running daemon.
pub struct Daemon {
    state: Arc<DaemonState>,
    stopped: mpsc::Receiver<StopReason>,
    // Dropping the monitor stops the session events, so it lives as long as the daemon.
    _session_monitor: Option<SessionMonitor>,
}

impl fmt::Debug for Daemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Daemon").finish_non_exhaustive()
    }
}

/// Reads the configuration. A file that does not exist is an empty configuration: the
/// daemon then serves vault keys only, once a vault is set up.
fn read_configuration(path: &Path) -> Result<Config, StartError> {
    match fs::read_to_string(path) {
        Ok(text) => text
            .parse()
            .map_err(|errors| StartError::ConfigInvalid { path: path.to_owned(), errors }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            diagnostics::info(format_args!(
                "no configuration at {}; starting with defaults",
                path.display()
            ));
            Ok(Config::default())
        }
        Err(error) => Err(StartError::ConfigUnreadable { path: path.to_owned(), error }),
    }
}

/// The prompter to run: the configured one, or `chaveiro-prompt` beside this executable.
fn prompter_program(config: &Config, home: &Path) -> PathBuf {
    if let Some(configured) = &config.agent.prompter {
        return expand_home(configured, home);
    }
    let name = if cfg!(windows) { "chaveiro-prompt.exe" } else { "chaveiro-prompt" };
    std::env::current_exe()
        .ok()
        .and_then(|executable| executable.parent().map(|directory| directory.join(name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

fn listen(endpoint: &Endpoint) -> Result<Listener, StartError> {
    Listener::bind(endpoint).map_err(|error| {
        if error.kind() == io::ErrorKind::AddrInUse {
            StartError::AlreadyRunning(endpoint.clone())
        } else {
            StartError::Listen { endpoint: endpoint.clone(), error }
        }
    })
}

/// Runs `serve` on a thread of its own. A listener that gives up ends the daemon: a
/// daemon that looks alive and accepts nothing is worse than one that is restarted.
fn spawn_listener(
    name: &'static str,
    state: &Arc<DaemonState>,
    serve: impl FnOnce(&Arc<DaemonState>) -> io::Error + Send + 'static,
) -> Result<(), StartError> {
    let state = Arc::clone(state);
    thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            let error = serve(&state);
            state.request_stop(StopReason::ListenerFailed { listener: name, error });
        })
        .map(drop)
        .map_err(StartError::Thread)
}

impl Daemon {
    /// Loads the configuration and the keys, opens the endpoints and starts serving.
    pub fn start(options: &Options) -> Result<Self, StartError> {
        Self::start_with(options, None)
    }

    /// Like [`Daemon::start`], asking the user through `approver` instead of the prompter
    /// program the configuration names.
    pub fn start_with(
        options: &Options,
        approver: Option<Box<dyn Approver>>,
    ) -> Result<Self, StartError> {
        let config = read_configuration(&options.config_file)?;

        // Bind first: it is what tells a second daemon from the first, before either
        // touches the audit log.
        let agent_listener = listen(&options.paths.agent)?;
        let wsl_listener = options.paths.wsl.as_ref().map(listen).transpose()?;
        let control_listener = listen(&options.paths.control)?;

        let audit_path = options.paths.audit_log();
        let audit = Arc::new(
            AuditLog::open(&audit_path, AuditLimits::default())
                .map_err(|error| StartError::AuditLog { path: audit_path, error })?,
        );

        let prompter = prompter_program(&config, &options.home);
        let approver = approver.unwrap_or_else(|| {
            if !prompter.is_file() {
                diagnostics::warning(format_args!(
                    "prompter {} not found: keys that need an approval will be refused",
                    prompter.display()
                ));
            }
            Box::new(ProcessApprover::new(prompter.clone()))
        });
        let hosts = Arc::new(KnownHostsFiles::new(
            known_hosts_paths(&options.home),
            Some(options.home.join(".ssh").join("config")),
            Vec::new(),
        ));
        let agent = Arc::new(Agent::new(
            AgentSettings {
                prompt_timeout: config.agent.prompt_timeout,
                burst: config.agent.burst,
            },
            approver,
            Box::new(Arc::clone(&audit)),
            Box::new(Arc::clone(&hosts)),
            Box::new(SystemClock),
        ));

        let (stop, stopped) = mpsc::channel();
        let state = Arc::new(DaemonState {
            options: options.clone(),
            agent: Arc::clone(&agent),
            audit,
            hosts,
            prompter,
            problems: Mutex::new(Vec::new()),
            started: SystemTime::now(),
            started_at: Instant::now(),
            stop: Mutex::new(stop),
        });
        state.apply(&config);

        spawn_listener("agent-listener", &state, move |state| {
            serve(&agent_listener, Transport::Local, &state.agent)
        })?;
        if let Some(listener) = wsl_listener {
            spawn_listener("wsl-listener", &state, move |state| {
                serve(&listener, Transport::Wsl, &state.agent)
            })?;
        }
        spawn_listener("control-listener", &state, move |state| {
            serve_control(&control_listener, state)
        })?;

        let sweeper = Arc::clone(&agent);
        thread::Builder::new()
            .name("key-sweeper".to_owned())
            .spawn(move || {
                loop {
                    // Wakes at the next expiry or when a key is retained; the hour is
                    // only a bound for a clock that jumped.
                    sweeper.sweep_and_wait(Duration::from_secs(3600));
                }
            })
            .map_err(StartError::Thread)?;

        let session_monitor = start_session_monitor(&agent);
        Ok(Self { state, stopped, _session_monitor: session_monitor })
    }

    /// The agent.
    #[must_use]
    pub fn agent(&self) -> &Arc<Agent> {
        &self.state.agent
    }

    /// A handle that makes [`Daemon::wait`] return, for whoever hears that the process
    /// has to end.
    #[must_use]
    pub fn stopper(&self) -> Stopper {
        Stopper { state: Arc::clone(&self.state) }
    }

    /// Blocks while the daemon serves. When it is asked to stop or can no longer serve,
    /// wipes every unlocked key, removes its sockets and returns why.
    ///
    /// The listener threads are still blocked in `accept` then; the caller ends the
    /// process.
    #[must_use]
    pub fn wait(self) -> StopReason {
        let reason = self.stopped.recv().unwrap_or(StopReason::Requested);
        self.state.agent.lock(None);
        let paths = &self.state.options.paths;
        for endpoint in [Some(&paths.agent), Some(&paths.control), paths.wsl.as_ref()] {
            // The listeners are alive, so these are this daemon's own sockets. A named
            // pipe needs nothing: it goes with the process.
            if let Some(Endpoint::UnixSocket(path)) = endpoint {
                let _ = fs::remove_file(path);
            }
        }
        reason
    }
}

/// Locks keys on session events. Without the monitor the daemon still works; keys then
/// lock by retention and by hand only.
fn start_session_monitor(agent: &Arc<Agent>) -> Option<SessionMonitor> {
    let agent = Arc::clone(agent);
    let monitor = SessionMonitor::start(move |event| {
        let relock = match event {
            SessionEvent::Locked => RelockEvent::ScreenLock,
            SessionEvent::Suspending => RelockEvent::Suspend,
            SessionEvent::Ending => RelockEvent::Logout,
            // Nothing unlocks by itself.
            SessionEvent::Unlocked | SessionEvent::Resumed => return,
        };
        let locked = agent.relock(relock);
        if locked > 0 {
            diagnostics::info(format_args!("{relock}: locked {locked} key(s)"));
        }
    });
    match monitor {
        Ok(monitor) => Some(monitor),
        Err(error) => {
            diagnostics::warning(format_args!(
                "no session events, keys will not lock on screen lock or sleep: {error}"
            ));
            None
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};

    use chaveiro_platform::display::DisplayEnvironment;
    use chaveiro_platform::ipc::Stream;
    use chaveiro_platform::paths::System;
    use chaveiro_ssh::agent::KeyState;
    use chaveiro_ssh_parse::wire::{Reader, Writer};

    use super::*;
    use crate::test_support::scripted_prompter;

    /// A daemon environment in a temporary directory: its own endpoints, a copy of one
    /// encrypted key fixture and a configuration that names the scripted prompter.
    pub(crate) struct Sandbox {
        directory: PathBuf,
        pub(crate) options: Options,
    }

    impl Sandbox {
        pub(crate) fn new(label: &str, config: &str) -> Self {
            let unique = format!("chaveiro-daemon-{label}-{}", std::process::id());
            let directory = std::env::temp_dir().join(&unique);
            let _ = fs::remove_dir_all(&directory);
            let home = directory.join("home");
            fs::create_dir_all(&home).unwrap();

            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../chaveiro-ssh/tests/fixtures/id_ed25519");
            let key = home.join("id_ed25519");
            fs::copy(fixture, &key).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            }

            let text = |path: &Path| path.display().to_string().replace('\\', "/");
            let environment = [
                ("CHAVEIRO_CONFIG_DIR", text(&directory.join("config"))),
                ("CHAVEIRO_CACHE_DIR", text(&directory.join("cache"))),
                ("CHAVEIRO_STATE_DIR", text(&directory.join("state"))),
                ("CHAVEIRO_RUNTIME_DIR", text(&directory.join("run"))),
                ("CHAVEIRO_PIPE_PREFIX", unique),
            ];
            let paths = Paths::resolve(
                System::current(),
                &|name| {
                    environment.iter().find(|(key, _)| *key == name).map(|(_, value)| value.into())
                },
                "test",
            )
            .unwrap();
            let config_file = paths.config_file();
            fs::create_dir_all(config_file.parent().unwrap()).unwrap();
            fs::write(&config_file, config.replace("{prompter}", &text(&scripted_prompter())))
                .unwrap();
            Self { directory, options: Options { paths, config_file, home } }
        }

        /// Replaces the configuration file, as an editor would.
        pub(crate) fn write_config(&self, config: &str) {
            let prompter = scripted_prompter().display().to_string().replace('\\', "/");
            fs::write(&self.options.config_file, config.replace("{prompter}", &prompter)).unwrap();
        }

        /// A new connection to the control endpoint.
        pub(crate) fn control(&self) -> chaveiro_proto::Client<Stream> {
            chaveiro_proto::Client::new(Stream::connect(&self.options.paths.control).unwrap())
        }

        /// Signs a file digest with the first served key, as `ssh-keygen -Y sign` asks.
        /// Returns the reply.
        pub(crate) fn sign_a_file(&self) -> Vec<u8> {
            let keys = listed_keys(&self.request(&[11]));
            let mut data = b"SSHSIG".to_vec();
            Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
            let mut sign = Vec::new();
            Writer::new(&mut sign).u8(13).string(&keys[0].0).string(&data).u32(0);
            self.request(&sign)
        }

        pub(crate) fn request(&self, body: &[u8]) -> Vec<u8> {
            let mut stream = Stream::connect(&self.options.paths.agent).unwrap();
            let mut frame = Vec::new();
            Writer::new(&mut frame).string(body);
            stream.write_all(&frame).unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut reply = vec![0_u8; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut reply).unwrap();
            reply
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    /// The script that types the passphrase of the key fixtures.
    pub(crate) const PASSPHRASE_SCRIPT: &str = "secret:correct horse battery staple";

    /// An approver that runs the scripted prompter with `script`.
    pub(crate) fn scripted(script: &str) -> Option<Box<dyn Approver>> {
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .with_arguments(vec![script.to_owned()]);
        Some(Box::new(approver))
    }

    pub(crate) fn config_with_key(name: &str) -> String {
        format!(
            "[agent]\nprompter = \"{{prompter}}\"\n\n[keys.\"{name}\"]\npath = \"~/id_ed25519\"\ngate = \"none\"\n"
        )
    }

    fn listed_keys(reply: &[u8]) -> Vec<(Vec<u8>, String)> {
        let mut reader = Reader::new(reply);
        assert_eq!(
            reader.u8("type").unwrap(),
            12,
            "(reply): expected IDENTITIES_ANSWER 12 | received: {reply:?}"
        );
        (0..reader.u32("count").unwrap())
            .map(|_| {
                (
                    reader.string("blob").unwrap().to_vec(),
                    reader.utf8("comment").unwrap().to_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn daemon_lists_and_signs_over_its_endpoint_and_records_the_signature() {
        let sandbox = Sandbox::new("sign", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();

        let keys = listed_keys(&sandbox.request(&[11]));
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].1, "work");

        // A file signature, as `ssh-keygen -Y sign` asks for.
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
        let mut sign = Vec::new();
        Writer::new(&mut sign).u8(13).string(&keys[0].0).string(&data).u32(0);
        let reply = sandbox.request(&sign);
        assert_eq!(reply[0], 14, "(reply): expected SIGN_RESPONSE 14 | received: {reply:?}");

        // The key is retained now, so a second signature needs no prompter at all.
        assert_eq!(sandbox.request(&sign)[0], 14);
        assert_eq!(daemon.agent().statuses().len(), 1);

        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        let lines: Vec<&str> = audit.lines().collect();
        assert_eq!(lines.len(), 2, "received: {audit}");
        assert!(
            lines[0].contains(r#""action":"sign","outcome":"allowed""#),
            "received: {}",
            lines[0]
        );
        assert!(lines[0].contains(r#""approval":"passphrase""#), "received: {}", lines[0]);
        assert!(lines[0].contains(r#""purpose":"signature file""#), "received: {}", lines[0]);
        assert!(lines[0].contains(r#""origin":"local""#), "received: {}", lines[0]);
        assert!(lines[1].contains(r#""approval":"none""#), "received: {}", lines[1]);
    }

    #[test]
    fn denied_request_fails_and_is_recorded() {
        // The approver is given, not taken from the configuration: whether this machine
        // has a graphical session must not decide the outcome.
        let sandbox = Sandbox::new("deny", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted("deny")).unwrap();
        assert_eq!(sandbox.sign_a_file(), [5]);
        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        assert!(
            audit.contains(r#""outcome":"denied","reason":"user-denied""#),
            "received: {audit}"
        );
    }

    #[test]
    fn request_is_refused_without_a_dialog_when_there_is_no_session_to_show_one_in() {
        let sandbox = Sandbox::new("headless", &config_with_key("work"));
        let headless = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Absent),
        )
        .with_arguments(vec![PASSPHRASE_SCRIPT.to_owned()]);
        let _daemon = Daemon::start_with(&sandbox.options, Some(Box::new(headless))).unwrap();
        assert_eq!(sandbox.sign_a_file(), [5]);
        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        assert!(
            audit.contains(r#""outcome":"refused","reason":"no-prompter""#),
            "received: {audit}"
        );
    }

    #[test]
    fn stop_wipes_the_keys_and_reports_why_the_daemon_ended() {
        let sandbox = Sandbox::new("stop", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        assert_eq!(sandbox.sign_a_file()[0], 14);
        let agent = Arc::clone(daemon.agent());
        assert!(matches!(agent.statuses()[0].state, KeyState::Unlocked { .. }));

        daemon.state.request_stop(StopReason::Requested);
        let reason = daemon.wait();
        assert!(matches!(reason, StopReason::Requested), "received: {reason}");
        assert_eq!(agent.statuses()[0].state, KeyState::Locked);
        for endpoint in [&sandbox.options.paths.agent, &sandbox.options.paths.control] {
            if let Endpoint::UnixSocket(path) = endpoint {
                assert!(!path.exists(), "(socket {}): expected it removed", path.display());
            }
        }
    }

    #[test]
    fn a_termination_request_stops_the_daemon_like_a_stop_command() {
        let sandbox = Sandbox::new("terminated", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        assert_eq!(sandbox.sign_a_file()[0], 14);
        let agent = Arc::clone(daemon.agent());
        let stopper = daemon.stopper();

        // As the termination listener does, from a thread of its own. A second request
        // while the first is being served changes nothing.
        thread::spawn(move || {
            stopper.stop(StopReason::Terminated(Termination::Terminate));
            stopper.stop(StopReason::Terminated(Termination::Interrupt));
        })
        .join()
        .unwrap();
        let reason = daemon.wait();

        assert!(
            matches!(reason, StopReason::Terminated(Termination::Terminate)),
            "expected the first request | received: {reason}"
        );
        assert_eq!(agent.statuses()[0].state, KeyState::Locked);
        for endpoint in [&sandbox.options.paths.agent, &sandbox.options.paths.control] {
            if let Endpoint::UnixSocket(path) = endpoint {
                assert!(!path.exists(), "(socket {}): expected it removed", path.display());
            }
        }
    }

    #[test]
    fn stop_reasons_say_what_happened() {
        assert_eq!(StopReason::Requested.to_string(), "stop requested over the control channel");
        assert_eq!(
            StopReason::Terminated(Termination::Terminate).to_string(),
            "asked to terminate"
        );
        let failed = StopReason::ListenerFailed {
            listener: "agent-listener",
            error: io::Error::other("pipe closed"),
        };
        assert_eq!(
            failed.to_string(),
            "(agent-listener): expected to keep accepting connections | received: pipe closed"
        );
    }

    #[test]
    fn second_daemon_on_the_same_endpoints_reports_the_first() {
        let sandbox = Sandbox::new("twice", &config_with_key("deny"));
        let _daemon = Daemon::start(&sandbox.options).unwrap();
        let error = Daemon::start(&sandbox.options).unwrap_err();
        assert!(matches!(error, StartError::AlreadyRunning(_)), "received: {error}");
        assert!(error.to_string().contains("already running"));
    }

    #[test]
    fn missing_configuration_starts_an_agent_with_no_keys() {
        let sandbox = Sandbox::new("empty", "");
        fs::remove_file(&sandbox.options.config_file).unwrap();
        let _daemon = Daemon::start(&sandbox.options).unwrap();
        assert!(listed_keys(&sandbox.request(&[11])).is_empty());
    }

    #[test]
    fn invalid_configuration_is_refused_with_every_problem_named() {
        let sandbox =
            Sandbox::new("invalid", "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\n");
        let error = Daemon::start(&sandbox.options).unwrap_err();
        assert!(matches!(error, StartError::ConfigInvalid { .. }), "received: {error}");
        assert!(error.to_string().contains("keys.work.gate"), "received: {error}");
        // Nothing was bound: a corrected configuration can start right away.
        fs::write(&sandbox.options.config_file, "").unwrap();
        Daemon::start(&sandbox.options).unwrap();
    }

    #[test]
    fn key_that_does_not_load_does_not_stop_the_daemon() {
        let config =
            "[keys.gone]\npath = \"~/no-such-file\"\n\n[keys.work]\npath = \"~/id_ed25519\"\n";
        let sandbox = Sandbox::new("partial", config);
        let _daemon = Daemon::start(&sandbox.options).unwrap();
        let keys = listed_keys(&sandbox.request(&[11]));
        assert_eq!(keys.iter().map(|(_, name)| name.as_str()).collect::<Vec<_>>(), ["work"]);
    }

    #[test]
    fn prompter_defaults_to_the_one_beside_the_executable() {
        let home = Path::new("/home/ana");
        let bundled = prompter_program(&Config::default(), home);
        assert!(bundled.file_name().unwrap().to_str().unwrap().starts_with("chaveiro-prompt"));
        assert_eq!(bundled.parent(), std::env::current_exe().unwrap().parent());

        let configured: Config = "[agent]\nprompter = \"~/bin/my-prompter\"\n".parse().unwrap();
        assert_eq!(prompter_program(&configured, home), home.join("bin/my-prompter"));
    }

    #[test]
    fn start_errors_name_what_was_expected() {
        let path = PathBuf::from("/x/config.toml");
        let unreadable =
            StartError::ConfigUnreadable { path: path.clone(), error: io::Error::other("denied") };
        assert!(unreadable.to_string().contains("expected a readable file | received: denied"));
        let listen = StartError::Listen {
            endpoint: Endpoint::NamedPipe("p".into()),
            error: io::Error::other("no"),
        };
        assert!(listen.to_string().contains("expected to listen | received: no"));
        let audit = StartError::AuditLog { path, error: io::Error::other("full") };
        assert!(audit.to_string().contains("expected a writable file | received: full"));
        assert!(
            StartError::Thread(io::Error::other("limit")).to_string().contains("received: limit")
        );
    }
}
