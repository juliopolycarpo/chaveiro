// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro stop --force`: ask the agent to stop as `chaveiro stop` does, and end its
//! process when it does not answer in time, or answers and stays.
//!
//! The process is the listener of the control connection, as the kernel names it: an
//! agent that hangs still has its connections completed by the kernel. When none completes
//! in time (on Windows, every pipe instance is taken by clients the hung agent never let
//! go), Windows looks among the user's processes for the one running this install's
//! `chaveiro-agent`, and ends it only when it is the only one.
//!
//! A held listener is ended only when its program is `chaveiro-agent`, read while it is
//! held. The kernel recorded the listener when the pipe instance or socket was created;
//! that process may have handed it on and exited, and its id gone to an unrelated
//! process, with the connection still open. An elevated `stop --force` could otherwise be
//! steered into ending a process that whoever set this up could not touch. A name that
//! cannot be read ends nothing either. An agent that answers and exits by itself needs no
//! check: nothing is ended then.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_i18n::tr;
use chaveiro_platform::agent_process::{EndableProcess, Ending};
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::Endpoint;
use chaveiro_proto::{Client, Request, Response};

/// How long each step of a forced stop waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForceStopWaits {
    /// For the agent to take the connection and answer the stop request.
    pub answer: Duration,
    /// For the process to exit once the agent said it was stopping: it locks its keys,
    /// closes its window and removes its sockets first.
    pub exit_after_stopping: Duration,
    /// For the process to exit once ended; on Unix, also between `SIGTERM` and `SIGKILL`.
    pub end: Duration,
}

/// The waits `chaveiro stop --force` uses.
pub const FORCE_STOP_WAITS: ForceStopWaits = ForceStopWaits {
    answer: Duration::from_secs(5),
    exit_after_stopping: Duration::from_secs(10),
    end: Duration::from_secs(5),
};

/// A process that can be waited for and ended: [`EndableProcess`], or a fake in tests.
pub trait AgentProcess {
    /// The process id.
    fn id(&self) -> u32;
    /// Waits up to `timeout` for the exit; returns whether it came.
    ///
    /// # Errors
    /// The error of the system call.
    fn wait_for_exit(&self, timeout: Duration) -> io::Result<bool>;
    /// Ends the process and waits up to `wait` for it to be gone.
    ///
    /// # Errors
    /// The error of the system call, or a timeout naming the process.
    fn end(&self, wait: Duration) -> io::Result<Ending>;
    /// The file name of the program the process runs, read while it is held.
    ///
    /// # Errors
    /// The name cannot be read, or the process exited meanwhile.
    fn program_name(&self) -> io::Result<String>;
}

/// The agent's program name, without `.exe`.
const AGENT_PROGRAM_NAME: &str = "chaveiro-agent";

/// Whether `name` is the agent's program: `chaveiro-agent`, and on Windows also with
/// `.exe` and in any ASCII case, as the file system there does not tell those apart.
fn is_agent_program_name(name: &str) -> bool {
    if cfg!(windows) {
        let lower = name.to_ascii_lowercase();
        lower.strip_suffix(".exe").unwrap_or(&lower) == AGENT_PROGRAM_NAME
    } else {
        name == AGENT_PROGRAM_NAME
    }
}

impl AgentProcess for EndableProcess {
    fn id(&self) -> u32 {
        Self::id(self)
    }

    fn program_name(&self) -> io::Result<String> {
        Self::program_name(self)
    }

    fn wait_for_exit(&self, timeout: Duration) -> io::Result<bool> {
        Self::wait_for_exit(self, timeout)
    }

    fn end(&self, wait: Duration) -> io::Result<Ending> {
        Self::end(self, wait)
    }
}

/// How the connection to the control endpoint went.
#[derive(Debug)]
pub enum Reach<P> {
    /// Connected; the listener's process is held.
    Held(P),
    /// Nothing listens there.
    NotRunning,
    /// Something listens, and takes no more connections.
    Busy,
    /// Anything else, as a message for the user.
    Failed(String),
}

/// What the conversation started by [`AgentAccess::ask_to_stop`] reports, in this order.
#[derive(Debug)]
pub enum StopProgress<P> {
    /// The connection; nothing follows unless it is [`Reach::Held`].
    Reached(Reach<P>),
    /// The agent's answer to the stop request, or why there is none. Boxed: a [`Response`]
    /// is large next to the other variant.
    Answered(Box<Result<Response, String>>),
}

/// The agent as a forced stop sees it: the real one through [`ControlChannelAccess`], or a
/// fake in tests.
pub trait AgentAccess {
    /// The process type held.
    type Process: AgentProcess;

    /// Starts asking the agent to stop, away from the caller, so that a hung agent cannot
    /// hold the caller: the progress arrives on the receiver.
    fn ask_to_stop(&self) -> Receiver<StopProgress<Self::Process>>;

    /// The control endpoint, for messages.
    fn control(&self) -> String;

    /// The program of this install's agent, for the search and its messages.
    fn agent_program(&self) -> &Path;

    /// The running processes of this user that run [`Self::agent_program`].
    ///
    /// # Errors
    /// Where they cannot be told apart from other programs, or the system refuses.
    fn running_agents(&self) -> io::Result<Vec<Self::Process>>;
}

/// Why a forced stop ended the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhyEnded {
    /// The agent said it was stopping and was still running [`ForceStopWaits::exit_after_stopping`] later.
    StillRunningAfterStopping,
    /// The agent took the connection and did not answer within [`ForceStopWaits::answer`].
    NoAnswer,
    /// The agent's answer was not that it is stopping: the text says what it was.
    UnexpectedAnswer(String),
    /// No connection was taken; the process was found as the only agent of this install.
    ControlEndpointBusy,
}

/// What a forced stop did, when it succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForceStopOutcome {
    /// Nothing listens on the control endpoint.
    NotRunning,
    /// The agent stopped on request and its process is gone.
    Stopped,
    /// The process was ended.
    Ended {
        /// The process id.
        process_id: u32,
        /// How it went.
        ending: Ending,
        /// Why.
        why: WhyEnded,
    },
}

/// Carries out `chaveiro stop --force` against `access`.
///
/// # Errors
///
/// A message naming what could not be done: the connection failed for another reason than
/// nothing listening, the process could not be ended, or, with no connection, the agent of
/// this install could not be told apart (none, several, or a system that cannot tell).
pub fn force_stop<A: AgentAccess>(
    access: &A,
    waits: &ForceStopWaits,
) -> Result<ForceStopOutcome, String> {
    let progress = access.ask_to_stop();
    let deadline = Instant::now() + waits.answer;
    let mut held: Option<A::Process> = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match progress.recv_timeout(left) {
            Ok(StopProgress::Reached(Reach::Held(process))) => held = Some(process),
            Ok(StopProgress::Reached(Reach::NotRunning)) => {
                return Ok(ForceStopOutcome::NotRunning);
            }
            Ok(StopProgress::Reached(Reach::Busy)) => break,
            Ok(StopProgress::Reached(Reach::Failed(message))) => return Err(message),
            Ok(StopProgress::Answered(answer)) => {
                let Some(process) = held else {
                    return Err("(stop request): expected an answer from a held process | \
                                received: one before the process was held"
                        .to_owned());
                };
                return match *answer {
                    Ok(Response::Stopping) => {
                        if process.wait_for_exit(waits.exit_after_stopping).map_err(|error| {
                            format!(
                                "(agent process {}): expected to wait for its exit | \
                                 received: {error}",
                                process.id()
                            )
                        })? {
                            Ok(ForceStopOutcome::Stopped)
                        } else {
                            end_held(access, &process, waits, WhyEnded::StillRunningAfterStopping)
                        }
                    }
                    Ok(_) => end_held(
                        access,
                        &process,
                        waits,
                        WhyEnded::UnexpectedAnswer("an answer of another kind".to_owned()),
                    ),
                    Err(text) => {
                        end_held(access, &process, waits, WhyEnded::UnexpectedAnswer(text))
                    }
                };
            }
            // Out of time, or the conversation ended without a word.
            Err(_) => break,
        }
    }
    match held {
        Some(process) => end_held(access, &process, waits, WhyEnded::NoAnswer),
        None => end_the_only_agent(access, waits),
    }
}

/// Ends the held listener of the control endpoint, once its program name says it is the
/// agent: see the module documentation for why the kernel's word is not enough.
fn end_held<A: AgentAccess>(
    access: &A,
    process: &A::Process,
    waits: &ForceStopWaits,
    why: WhyEnded,
) -> Result<ForceStopOutcome, String> {
    let received = match process.program_name() {
        Ok(name) if is_agent_program_name(&name) => return end(process, waits, why),
        Ok(name) => format!("pid {} {name}", process.id()),
        Err(error) => format!("pid {}, whose name cannot be read: {error}", process.id()),
    };
    Err(format!(
        "(listener of {}): expected {AGENT_PROGRAM_NAME} | received: {received}\nNothing was \
         ended.",
        access.control()
    ))
}

fn end(
    process: &impl AgentProcess,
    waits: &ForceStopWaits,
    why: WhyEnded,
) -> Result<ForceStopOutcome, String> {
    let ending = process.end(waits.end).map_err(|error| {
        format!("(agent process {}): expected it ended | received: {error}", process.id())
    })?;
    Ok(ForceStopOutcome::Ended { process_id: process.id(), ending, why })
}

/// With no connection: the agent of this install, when exactly one runs for this user.
fn end_the_only_agent<A: AgentAccess>(
    access: &A,
    waits: &ForceStopWaits,
) -> Result<ForceStopOutcome, String> {
    let control = access.control();
    let program = access.agent_program().display().to_string();
    let no_connection =
        format!("the agent at {control} took no connection within {}s", waits.answer.as_secs_f32());
    let mut running = access.running_agents().map_err(|error| {
        let hint = if cfg!(unix) {
            "\nFind it with `pgrep -u \"$USER\" -x chaveiro-agent` and end it with `kill <pid>`."
        } else {
            ""
        };
        format!("{error}\nNothing was ended: {no_connection}.{hint}")
    })?;
    match running.len() {
        1 => {
            let process = running.remove(0);
            end(&process, waits, WhyEnded::ControlEndpointBusy)
        }
        0 => Err(format!(
            "(agent process): expected one chaveiro-agent of yours running {program} | \
             received: none\nNothing was ended: {no_connection}."
        )),
        count => {
            let ids: Vec<String> = running.iter().map(|process| process.id().to_string()).collect();
            Err(format!(
                "(agent process): expected one chaveiro-agent of yours running {program} | \
                 received: {count}, pids {}\nNothing was ended: {no_connection}, and which of \
                 them listens there cannot be told.",
                ids.join(", ")
            ))
        }
    }
}

/// What `chaveiro stop --force` prints for `outcome`.
#[must_use]
pub fn render_force_stop(outcome: &ForceStopOutcome, waits: &ForceStopWaits) -> String {
    let (process_id, ending, why) = match outcome {
        ForceStopOutcome::NotRunning => return tr!("The agent is not running.\n").to_owned(),
        ForceStopOutcome::Stopped => {
            return tr!("The agent locked its keys and stopped.\n").to_owned();
        }
        ForceStopOutcome::Ended { process_id, ending, why } => (process_id, ending, why),
    };
    // A clause that follows a colon in the sentences below, so each reads as its own
    // sentence in a translation.
    let ended = match ending {
        Ending::AlreadyExited => tr!(
            "its process, pid {process_id}, exited by itself meanwhile",
            process_id = process_id
        ),
        Ending::Terminated => tr!("ended its process, pid {process_id}", process_id = process_id),
        Ending::ExitedOnSigterm => {
            tr!("ended its process, pid {process_id}, with SIGTERM", process_id = process_id)
        }
        Ending::Killed => tr!(
            "ended its process, pid {process_id}, with SIGKILL: it was still running {seconds}s after SIGTERM",
            process_id = process_id,
            seconds = waits.end.as_secs_f32()
        ),
    };
    match why {
        WhyEnded::StillRunningAfterStopping => tr!(
            "The agent said it was stopping and was still running {seconds}s later: {ended}.\n",
            seconds = waits.exit_after_stopping.as_secs_f32(),
            ended = ended
        ),
        WhyEnded::NoAnswer => tr!(
            "The agent did not answer within {seconds}s: {ended}. Its keys went with it.\n",
            seconds = waits.answer.as_secs_f32(),
            ended = ended
        ),
        // The answer is the agent's own sentence, in English.
        WhyEnded::UnexpectedAnswer(answer) => {
            tr!(
                "The agent did not take the stop request ({answer}): {ended}.\n",
                answer = answer,
                ended = ended
            )
        }
        WhyEnded::ControlEndpointBusy => tr!(
            "The agent took no connection within {seconds}s; it was the only chaveiro-agent of yours \
             from this install: {ended}. Its keys went with it.\n",
            seconds = waits.answer.as_secs_f32(),
            ended = ended
        ),
    }
}

/// The real agent: its control endpoint, and the program of this install's agent.
#[derive(Debug, Clone)]
pub struct ControlChannelAccess {
    /// Where the agent listens for `chaveiro`.
    pub control: Endpoint,
    /// This install's `chaveiro-agent`.
    pub agent_program: PathBuf,
}

/// Connects to `control`, holds the listener's process and asks it to stop, reporting
/// each step on `progress`. A closed receiver only means nobody waits any longer.
fn converse(control: &Endpoint, progress: &mpsc::Sender<StopProgress<EndableProcess>>) {
    let stream = match Stream::connect(control) {
        Ok(stream) => stream,
        Err(error) => {
            let reach = match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Reach::NotRunning,
                // Every pipe instance taken, or the socket's queue full.
                io::ErrorKind::TimedOut => Reach::Busy,
                _ => Reach::Failed(format!(
                    "(control endpoint {control}): expected to connect | received: {error}"
                )),
            };
            let _ = progress.send(StopProgress::Reached(reach));
            return;
        }
    };
    // Held before anything is sent: an agent that hangs from here on can still be ended.
    let process = match EndableProcess::listening_on(&stream) {
        Ok(process) => process,
        Err(error) => {
            let _ = progress.send(StopProgress::Reached(Reach::Failed(format!(
                "(agent process behind {control}): expected the kernel to name and open it | \
                 received: {error}"
            ))));
            return;
        }
    };
    if progress.send(StopProgress::Reached(Reach::Held(process))).is_err() {
        return;
    }
    let answer = Client::new(stream).call(&Request::Stop).map_err(|error| error.to_string());
    let _ = progress.send(StopProgress::Answered(Box::new(answer)));
}

impl AgentAccess for ControlChannelAccess {
    type Process = EndableProcess;

    fn ask_to_stop(&self) -> Receiver<StopProgress<EndableProcess>> {
        let (sender, receiver) = mpsc::channel();
        let control = self.control.clone();
        // The thread is left behind if the agent never answers; the program's exit ends it.
        let spawned = thread::Builder::new().name("force-stop".to_owned()).spawn({
            let sender = sender.clone();
            move || converse(&control, &sender)
        });
        if let Err(error) = spawned {
            let _ = sender.send(StopProgress::Reached(Reach::Failed(format!(
                "(thread): expected it to start | received: {error}"
            ))));
        }
        receiver
    }

    fn control(&self) -> String {
        self.control.to_string()
    }

    fn agent_program(&self) -> &Path {
        &self.agent_program
    }

    fn running_agents(&self) -> io::Result<Vec<EndableProcess>> {
        EndableProcess::running_from(&self.agent_program)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::mpsc::Sender;

    use chaveiro_i18n::{Language, with_language};
    use chaveiro_platform::ipc::Listener;
    use chaveiro_platform::paths::Paths;
    use chaveiro_proto::write_response;

    use super::*;

    /// Short waits, so that a test of a timeout takes a fraction of a second.
    const TEST_WAITS: ForceStopWaits = ForceStopWaits {
        answer: Duration::from_millis(200),
        exit_after_stopping: Duration::from_millis(300),
        end: Duration::from_millis(400),
    };

    /// A process that records what was done to it and answers as told.
    #[derive(Debug, Clone)]
    struct RecordingAgentProcess {
        id: u32,
        /// What `wait_for_exit` answers.
        exits: bool,
        /// What `end` answers.
        ending: Result<Ending, io::ErrorKind>,
        /// What `program_name` answers; `None` cannot be read.
        name: Option<&'static str>,
        calls: Rc<RefCell<Vec<String>>>,
    }

    impl RecordingAgentProcess {
        fn new(id: u32, exits: bool, ending: Result<Ending, io::ErrorKind>) -> Self {
            Self { id, exits, ending, name: Some(AGENT_PROGRAM_NAME), calls: Rc::default() }
        }

        fn named(self, name: Option<&'static str>) -> Self {
            Self { name, ..self }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl AgentProcess for RecordingAgentProcess {
        fn id(&self) -> u32 {
            self.id
        }

        fn wait_for_exit(&self, timeout: Duration) -> io::Result<bool> {
            self.calls.borrow_mut().push(format!("wait {}ms", timeout.as_millis()));
            Ok(self.exits)
        }

        fn end(&self, wait: Duration) -> io::Result<Ending> {
            self.calls.borrow_mut().push(format!("end {}ms", wait.as_millis()));
            self.ending.map_err(|kind| io::Error::new(kind, "refused by the fake"))
        }

        fn program_name(&self) -> io::Result<String> {
            self.name.map(str::to_owned).ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "(name): unreadable in the fake")
            })
        }
    }

    #[test]
    fn a_held_listener_that_is_not_the_agent_is_never_ended() {
        let impostor = RecordingAgentProcess::new(4242, false, Ok(Ending::Terminated))
            .named(Some("notepad.exe"));
        let access = ScriptedAgentAccess::new(vec![held(&impostor)]);
        assert_eq!(
            force_stop(&access, &TEST_WAITS).unwrap_err(),
            "(listener of \\\\.\\pipe\\chaveiro-test-control): expected chaveiro-agent | \
             received: pid 4242 notepad.exe\nNothing was ended."
        );
        assert!(impostor.calls().is_empty(), "received: {:?}", impostor.calls());

        // The same after a "stopping" that is not followed by an exit.
        let stays = RecordingAgentProcess::new(4243, false, Ok(Ending::Terminated))
            .named(Some("notepad.exe"));
        let access = ScriptedAgentAccess::new(vec![
            held(&stays),
            StopProgress::Answered(Box::new(Ok(Response::Stopping))),
        ]);
        assert!(force_stop(&access, &TEST_WAITS).unwrap_err().ends_with("Nothing was ended."));
        assert_eq!(stays.calls(), ["wait 300ms"]);
    }

    #[test]
    fn a_held_listener_whose_name_cannot_be_read_is_never_ended() {
        let unreadable =
            RecordingAgentProcess::new(4244, false, Ok(Ending::Terminated)).named(None);
        let access = ScriptedAgentAccess::new(vec![
            held(&unreadable),
            StopProgress::Answered(Box::new(Err(
                "(control response): connection closed".to_owned()
            ))),
        ]);
        assert_eq!(
            force_stop(&access, &TEST_WAITS).unwrap_err(),
            "(listener of \\\\.\\pipe\\chaveiro-test-control): expected chaveiro-agent | \
             received: pid 4244, whose name cannot be read: (name): unreadable in the fake\n\
             Nothing was ended."
        );
        assert!(unreadable.calls().is_empty());
    }

    #[test]
    fn the_agent_program_name_is_recognized_as_the_system_spells_it() {
        assert!(is_agent_program_name("chaveiro-agent"));
        for other in ["notepad.exe", "chaveiro-agent2", "chaveiro", ""] {
            assert!(!is_agent_program_name(other), "(name {other:?}): expected refused");
        }
        // Windows file names ignore case and carry the extension; Linux's do neither.
        for spelling in ["chaveiro-agent.exe", "CHAVEIRO-AGENT.EXE", "Chaveiro-Agent"] {
            assert_eq!(is_agent_program_name(spelling), cfg!(windows), "(name {spelling:?})");
        }
    }

    /// An agent whose conversation is scripted: the steps are sent at once, and the
    /// sender is kept, so that a script without an answer times out as a hung agent does.
    struct ScriptedAgentAccess {
        steps: RefCell<Vec<StopProgress<RecordingAgentProcess>>>,
        kept_sender: RefCell<Option<Sender<StopProgress<RecordingAgentProcess>>>>,
        running: RefCell<Option<io::Result<Vec<RecordingAgentProcess>>>>,
    }

    impl ScriptedAgentAccess {
        fn new(steps: Vec<StopProgress<RecordingAgentProcess>>) -> Self {
            Self {
                steps: RefCell::new(steps),
                kept_sender: RefCell::default(),
                running: RefCell::new(Some(Ok(Vec::new()))),
            }
        }

        fn with_running(self, running: io::Result<Vec<RecordingAgentProcess>>) -> Self {
            *self.running.borrow_mut() = Some(running);
            self
        }
    }

    impl AgentAccess for ScriptedAgentAccess {
        type Process = RecordingAgentProcess;

        fn ask_to_stop(&self) -> Receiver<StopProgress<RecordingAgentProcess>> {
            let (sender, receiver) = mpsc::channel();
            for step in self.steps.borrow_mut().drain(..) {
                sender.send(step).unwrap();
            }
            *self.kept_sender.borrow_mut() = Some(sender);
            receiver
        }

        fn control(&self) -> String {
            r"\\.\pipe\chaveiro-test-control".to_owned()
        }

        fn agent_program(&self) -> &Path {
            Path::new(r"C:\chaveiro\chaveiro-agent.exe")
        }

        fn running_agents(&self) -> io::Result<Vec<RecordingAgentProcess>> {
            self.running.borrow_mut().take().expect("(running_agents): expected one call")
        }
    }

    fn held(process: &RecordingAgentProcess) -> StopProgress<RecordingAgentProcess> {
        StopProgress::Reached(Reach::Held(process.clone()))
    }

    #[test]
    fn an_agent_that_stops_on_request_is_waited_for_and_never_ended() {
        let agent = RecordingAgentProcess::new(41, true, Ok(Ending::Terminated));
        let access = ScriptedAgentAccess::new(vec![
            held(&agent),
            StopProgress::Answered(Box::new(Ok(Response::Stopping))),
        ]);

        let outcome = force_stop(&access, &TEST_WAITS).unwrap();

        assert_eq!(outcome, ForceStopOutcome::Stopped);
        assert_eq!(agent.calls(), ["wait 300ms"]);
        assert_eq!(
            render_force_stop(&outcome, &TEST_WAITS),
            "The agent locked its keys and stopped.\n"
        );
    }

    #[test]
    fn an_agent_that_says_it_stops_and_stays_is_ended() {
        let agent = RecordingAgentProcess::new(42, false, Ok(Ending::Terminated));
        let access = ScriptedAgentAccess::new(vec![
            held(&agent),
            StopProgress::Answered(Box::new(Ok(Response::Stopping))),
        ]);

        let outcome = force_stop(&access, &TEST_WAITS).unwrap();

        assert_eq!(agent.calls(), ["wait 300ms", "end 400ms"]);
        assert_eq!(
            render_force_stop(&outcome, &TEST_WAITS),
            "The agent said it was stopping and was still running 0.3s later: ended its \
             process, pid 42.\n"
        );
    }

    #[test]
    fn an_agent_that_does_not_answer_in_time_is_ended() {
        let agent = RecordingAgentProcess::new(43, false, Ok(Ending::Killed));
        let access = ScriptedAgentAccess::new(vec![held(&agent)]);

        let started = Instant::now();
        let outcome = force_stop(&access, &TEST_WAITS).unwrap();

        assert!(
            started.elapsed() >= TEST_WAITS.answer,
            "(no answer): expected the full {:?} waited | received: {:?}",
            TEST_WAITS.answer,
            started.elapsed()
        );
        assert_eq!(agent.calls(), ["end 400ms"]);
        assert_eq!(
            outcome,
            ForceStopOutcome::Ended {
                process_id: 43,
                ending: Ending::Killed,
                why: WhyEnded::NoAnswer
            }
        );
        assert_eq!(
            render_force_stop(&outcome, &TEST_WAITS),
            "The agent did not answer within 0.2s: ended its process, pid 43, with SIGKILL: it \
             was still running 0.4s after SIGTERM. Its keys went with it.\n"
        );
    }

    #[test]
    fn a_broken_answer_ends_the_process_and_names_what_came() {
        let agent = RecordingAgentProcess::new(44, false, Ok(Ending::AlreadyExited));
        let access = ScriptedAgentAccess::new(vec![
            held(&agent),
            StopProgress::Answered(Box::new(Err(
                "(control response): connection closed".to_owned()
            ))),
        ]);

        let outcome = force_stop(&access, &TEST_WAITS).unwrap();

        assert_eq!(agent.calls(), ["end 400ms"]);
        assert_eq!(
            render_force_stop(&outcome, &TEST_WAITS),
            "The agent did not take the stop request ((control response): connection closed): \
             its process, pid 44, exited by itself meanwhile.\n"
        );
    }

    #[test]
    fn nothing_listening_is_not_running_and_a_failed_connection_is_the_error() {
        let access = ScriptedAgentAccess::new(vec![StopProgress::Reached(Reach::NotRunning)]);
        let outcome = force_stop(&access, &TEST_WAITS).unwrap();
        assert_eq!(render_force_stop(&outcome, &TEST_WAITS), "The agent is not running.\n");

        let refused = "(pipe owner): expected the current user | received: another account";
        let access =
            ScriptedAgentAccess::new(vec![StopProgress::Reached(Reach::Failed(refused.into()))]);
        assert_eq!(force_stop(&access, &TEST_WAITS).unwrap_err(), refused);
    }

    #[test]
    fn a_process_that_cannot_be_ended_is_the_error() {
        let agent = RecordingAgentProcess::new(45, false, Err(io::ErrorKind::PermissionDenied));
        let access = ScriptedAgentAccess::new(vec![held(&agent)]);
        assert_eq!(
            force_stop(&access, &TEST_WAITS).unwrap_err(),
            "(agent process 45): expected it ended | received: refused by the fake"
        );
    }

    #[test]
    fn with_no_connection_the_only_agent_of_this_install_is_ended() {
        let agent = RecordingAgentProcess::new(46, false, Ok(Ending::Terminated));
        for steps in [vec![StopProgress::Reached(Reach::Busy)], Vec::new()] {
            let access = ScriptedAgentAccess::new(steps).with_running(Ok(vec![agent.clone()]));
            let outcome = force_stop(&access, &TEST_WAITS).unwrap();
            assert_eq!(
                render_force_stop(&outcome, &TEST_WAITS),
                "The agent took no connection within 0.2s; it was the only chaveiro-agent of \
                 yours from this install: ended its process, pid 46. Its keys went with it.\n"
            );
        }
        assert_eq!(agent.calls(), ["end 400ms", "end 400ms"]);
    }

    #[test]
    fn the_result_of_a_forced_stop_reads_in_each_language() {
        let ended = |ending, why| ForceStopOutcome::Ended { process_id: 49, ending, why };
        let outcomes = [
            ForceStopOutcome::NotRunning,
            ForceStopOutcome::Stopped,
            ended(Ending::Terminated, WhyEnded::StillRunningAfterStopping),
            ended(Ending::Killed, WhyEnded::NoAnswer),
            ended(Ending::AlreadyExited, WhyEnded::UnexpectedAnswer("a refusal".into())),
            ended(Ending::Terminated, WhyEnded::ControlEndpointBusy),
        ];
        for outcome in outcomes {
            let english =
                with_language(Language::English, || render_force_stop(&outcome, &TEST_WAITS));
            for language in Language::ALL {
                let text = with_language(language, || render_force_stop(&outcome, &TEST_WAITS));
                assert!(
                    !text.contains('{') && text.ends_with('\n'),
                    "({tag}): expected a finished sentence with every placeholder filled | received: {text:?}",
                    tag = language.tag()
                );
                if matches!(outcome, ForceStopOutcome::Ended { .. }) {
                    assert!(
                        text.contains("pid 49"),
                        "({tag}): expected the process id | received: {text:?}",
                        tag = language.tag()
                    );
                }
                assert!(
                    language == Language::English || text != english,
                    "({tag}): expected words that differ from English | received: {text:?}",
                    tag = language.tag()
                );
            }
        }
        assert_eq!(
            with_language(Language::BrazilianPortuguese, || render_force_stop(
                &ended(Ending::Killed, WhyEnded::NoAnswer),
                &TEST_WAITS
            )),
            "O agente não respondeu em 0.2s: o processo dele, pid 49, foi encerrado com SIGKILL: \
             continuava em execução 0.4s depois do SIGTERM. As chaves dele foram junto.\n"
        );
    }

    #[test]
    fn with_no_connection_none_or_several_agents_end_nothing() {
        let none = ScriptedAgentAccess::new(vec![StopProgress::Reached(Reach::Busy)]);
        assert_eq!(
            force_stop(&none, &TEST_WAITS).unwrap_err(),
            r"(agent process): expected one chaveiro-agent of yours running C:\chaveiro\chaveiro-agent.exe | received: none
Nothing was ended: the agent at \\.\pipe\chaveiro-test-control took no connection within 0.2s."
        );

        let first = RecordingAgentProcess::new(47, false, Ok(Ending::Terminated));
        let second = RecordingAgentProcess::new(48, false, Ok(Ending::Terminated));
        let several = ScriptedAgentAccess::new(vec![StopProgress::Reached(Reach::Busy)])
            .with_running(Ok(vec![first.clone(), second.clone()]));
        let error = force_stop(&several, &TEST_WAITS).unwrap_err();
        assert!(
            error.contains("| received: 2, pids 47, 48\nNothing was ended"),
            "(several agents): expected both pids named | received: {error}"
        );
        assert!(first.calls().is_empty() && second.calls().is_empty());

        let unsupported = ScriptedAgentAccess::new(vec![StopProgress::Reached(Reach::Busy)])
            .with_running(Err(io::Error::new(io::ErrorKind::Unsupported, "(search): no way")));
        let error = force_stop(&unsupported, &TEST_WAITS).unwrap_err();
        assert!(
            error.starts_with("(search): no way\nNothing was ended: the agent at"),
            "(unsupported search): expected the reason first | received: {error}"
        );
    }

    /// Accepts one connection on `endpoint`, reads a request and answers `stopping`.
    fn answer_one_stop(listener: Listener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let stream = listener.accept().unwrap();
            let mut reader = io::BufReader::new(stream);
            let request = chaveiro_proto::read_request(&mut reader).unwrap();
            assert!(request.is_some(), "(stop request): expected one line");
            write_response(reader.get_mut(), &Response::Stopping).unwrap();
        })
    }

    fn unique_control(label: &str) -> Endpoint {
        let name = format!("chaveiro-force-stop-test-{label}-{}", std::process::id());
        if cfg!(windows) {
            Endpoint::NamedPipe(name)
        } else {
            Endpoint::UnixSocket(Paths::sandbox_base_directory().join(name).join("control.sock"))
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn the_control_channel_holds_the_listener_and_relays_its_answer() {
        let control = unique_control("answer");
        let listener = Listener::bind(&control).unwrap();
        let server = answer_one_stop(listener);
        let access = ControlChannelAccess {
            control: control.clone(),
            agent_program: PathBuf::from("unused"),
        };

        let progress = access.ask_to_stop();

        let Ok(StopProgress::Reached(Reach::Held(process))) =
            progress.recv_timeout(Duration::from_secs(5))
        else {
            panic!("(first progress): expected the listener held");
        };
        assert_eq!(process.id(), std::process::id(), "(held process): expected this test");
        let answer = progress.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            matches!(&answer, StopProgress::Answered(answered) if matches!(**answered, Ok(Response::Stopping))),
            "(answer): expected stopping | received: {answer:?}"
        );
        server.join().unwrap();
        if let Endpoint::UnixSocket(path) = &control {
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }

    #[test]
    fn the_control_channel_with_nothing_listening_is_not_running() {
        let access = ControlChannelAccess {
            control: unique_control("nobody"),
            agent_program: PathBuf::from("unused"),
        };
        let first = access.ask_to_stop().recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            matches!(first, StopProgress::Reached(Reach::NotRunning)),
            "(nothing listening): expected NotRunning | received: {first:?}"
        );
        assert_eq!(access.agent_program(), Path::new("unused"));
        assert_eq!(access.control(), access.control.to_string());
    }
}
