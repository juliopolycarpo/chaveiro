// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon as the window sees it: something that answers control requests.
//!
//! [`ControlDaemon`] is the real one, over the control endpoint. The fixture mode puts
//! [`crate::fixture::FixtureDaemon`] in its place, so every screen can be shown without an
//! agent or a server.

use std::fmt;
use std::io;

use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::Endpoint;
use chaveiro_proto::{
    AnswerDeadline, CallError, Client, ControlError, Event, Request, Response, Watch,
};

/// Why a request got no answer to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonError {
    /// Nothing listens on the control endpoint: the agent is not running.
    NotRunning {
        /// Where the window looked for it.
        endpoint: String,
    },
    /// The agent answered that it did not carry the request out.
    Refused(ControlError),
    /// The agent took no connection, or gave no answer, in the time a client waits for
    /// one: it hangs, or is suspended. The message names what was waited for.
    NoAnswer(String),
    /// The connection failed, or the answer could not be read.
    Failed(String),
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning { endpoint } => {
                write!(
                    f,
                    "(control endpoint {endpoint}): expected the agent | received: nothing listens"
                )
            }
            Self::Refused(error) => write!(f, "{error}"),
            Self::NoAnswer(message) | Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DaemonError {}

/// Something that answers control requests. Calls block until the answer comes, which for a
/// request that opens one of the daemon's dialogs is when the user has answered it; the
/// window makes them on threads of their own.
pub trait Daemon: Send + Sync {
    /// Sends `request` and waits for its answer. A returned [`Response`] is never
    /// [`Response::Error`]: that is [`DaemonError::Refused`].
    ///
    /// # Errors
    ///
    /// See [`DaemonError`].
    fn call(&self, request: &Request) -> Result<Response, DaemonError>;

    /// As [`Daemon::call`], but once connected it waits for the answer as long as it
    /// takes. For the window's poll, which says by itself when the agent is late and then
    /// keeps waiting on this one connection: on Windows each new connection to an agent
    /// that hangs keeps one of its four pipe instances taken.
    ///
    /// # Errors
    ///
    /// See [`DaemonError`]: [`DaemonError::NoAnswer`] when the agent takes no connection in
    /// time.
    fn call_unbounded(&self, request: &Request) -> Result<Response, DaemonError> {
        self.call(request)
    }

    /// Subscribes to the daemon's events on a connection of its own. A daemon older than
    /// events refuses with [`chaveiro_proto::ErrorCode::UnknownRequest`].
    ///
    /// # Errors
    ///
    /// See [`DaemonError`].
    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError>;
}

/// The events of one subscription, in the order the daemon sent them.
pub trait EventFeed: Send {
    /// Whether the daemon took this process for the window it started itself.
    fn is_window(&self) -> bool;

    /// Waits for the next event. `Ok(None)` when the daemon ended the subscription: it
    /// stopped, or it dropped a subscriber that fell behind.
    ///
    /// # Errors
    ///
    /// The connection failed, or an event could not be read.
    fn next_event(&mut self) -> Result<Option<Event>, DaemonError>;
}

/// The running agent, reached over its control endpoint.
///
/// Each call opens a connection of its own. The daemon serves connections on separate
/// threads, so a request that waits for a dialog does not hold up the status the window
/// polls meanwhile; and a daemon that restarted is simply found again on the next call.
#[derive(Debug, Clone)]
pub struct ControlDaemon {
    endpoint: Endpoint,
}

impl ControlDaemon {
    /// The agent listening on `endpoint`.
    #[must_use]
    pub const fn new(endpoint: Endpoint) -> Self {
        Self { endpoint }
    }
}

impl ControlDaemon {
    /// A connection to the agent, which waits for each answer as long as it takes. The
    /// connection itself is bounded by [`chaveiro_platform::ipc::CONNECT_WAIT`].
    fn connect_unbounded(&self) -> Result<Client<Stream>, DaemonError> {
        Stream::connect(&self.endpoint)
            .map(Client::new)
            .map_err(|error| connect_error(&self.endpoint, &error))
    }

    /// A connection to the agent that gives up on a late answer, so that a hung agent
    /// does not hold a thread of the window forever. A request that waits on the user has
    /// no bound: see [`chaveiro_proto::AnswerWait`].
    fn connect(&self) -> Result<Client<Stream>, DaemonError> {
        let stream = Stream::connect(&self.endpoint)
            .map_err(|error| connect_error(&self.endpoint, &error))?;
        let interrupter = stream.interrupter().map_err(|error| {
            DaemonError::Failed(format!(
                "(control connection {}): expected a way to bound the wait for the agent | \
                 received: {error}",
                self.endpoint
            ))
        })?;
        let deadline =
            AnswerDeadline::new(self.endpoint.to_string(), move || interrupter.interrupt());
        Ok(Client::with_answer_deadline(stream, deadline))
    }
}

impl Daemon for ControlDaemon {
    fn call(&self, request: &Request) -> Result<Response, DaemonError> {
        self.connect()?.call(request).map_err(call_error)
    }

    fn call_unbounded(&self, request: &Request) -> Result<Response, DaemonError> {
        self.connect_unbounded()?.call(request).map_err(call_error)
    }

    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
        // Not bounded, the answer to the subscription included: events come when they
        // come. A subscription that gave up on a hung agent and tried again would take one
        // more of its pipe instances each time; this one waits on the connection it has.
        let watch = self.connect_unbounded()?.watch().map_err(call_error)?;
        Ok(Box::new(ControlEventFeed { watch }))
    }
}

fn call_error(error: CallError) -> DaemonError {
    match error {
        CallError::Refused(refusal) => DaemonError::Refused(refusal),
        no_answer @ CallError::NoAnswer { .. } => DaemonError::NoAnswer(no_answer.to_string()),
        other => DaemonError::Failed(other.to_string()),
    }
}

/// A subscription over the control endpoint.
struct ControlEventFeed {
    watch: Watch<Stream>,
}

impl EventFeed for ControlEventFeed {
    fn is_window(&self) -> bool {
        self.watch.is_window()
    }

    fn next_event(&mut self) -> Result<Option<Event>, DaemonError> {
        self.watch.next_event().map_err(|error| {
            DaemonError::Failed(format!(
                "(control events): expected the next event | received: {error}"
            ))
        })
    }
}

/// What a failed connection means: no agent, or something else that is wrong.
fn connect_error(endpoint: &Endpoint, error: &io::Error) -> DaemonError {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            DaemonError::NotRunning { endpoint: endpoint.to_string() }
        }
        // The error names the endpoint and the wait.
        io::ErrorKind::TimedOut => DaemonError::NoAnswer(format!(
            "{error}; if the agent hangs, `chaveiro stop --force` ends it"
        )),
        _ => DaemonError::Failed(format!(
            "(control endpoint {endpoint}): expected to connect | received: {error}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::ErrorCode;

    use super::*;

    fn missing_endpoint() -> Endpoint {
        if cfg!(windows) {
            Endpoint::NamedPipe("chaveiro-gui-test-nobody-listens-here".into())
        } else {
            Endpoint::UnixSocket(std::env::temp_dir().join("chaveiro-gui-test-nobody-listens.sock"))
        }
    }

    #[test]
    fn an_endpoint_nobody_listens_on_means_the_agent_is_not_running() {
        let daemon = ControlDaemon::new(missing_endpoint());
        match daemon.call(&Request::Status) {
            Err(DaemonError::NotRunning { endpoint }) => {
                assert_eq!(endpoint, missing_endpoint().to_string());
            }
            other => panic!("expected NotRunning | received: {other:?}"),
        }
    }

    #[test]
    fn a_watch_without_an_agent_says_it_is_not_running() {
        let daemon = ControlDaemon::new(missing_endpoint());
        match daemon.watch() {
            Err(DaemonError::NotRunning { endpoint }) => {
                assert_eq!(endpoint, missing_endpoint().to_string());
            }
            Err(other) => panic!("(watch): expected NotRunning | received: {other:?}"),
            Ok(_) => panic!("(watch): expected NotRunning | received: a subscription"),
        }
    }

    #[test]
    fn connection_errors_other_than_absence_are_failures_naming_the_endpoint() {
        let endpoint = missing_endpoint();
        let denied = io::Error::new(io::ErrorKind::PermissionDenied, "access denied");
        let error = connect_error(&endpoint, &denied);
        assert_eq!(
            error.to_string(),
            format!("(control endpoint {endpoint}): expected to connect | received: access denied")
        );
        let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        assert!(matches!(connect_error(&endpoint, &refused), DaemonError::NotRunning { .. }));
        let busy = io::Error::new(io::ErrorKind::TimedOut, "every pipe instance busy");
        assert_eq!(
            connect_error(&endpoint, &busy),
            DaemonError::NoAnswer(
                "every pipe instance busy; if the agent hangs, `chaveiro stop --force` ends it"
                    .to_owned()
            ),
            "(connect timed out): expected the agent taken for one that does not answer"
        );
    }

    #[test]
    fn a_late_answer_is_no_answer_and_other_call_errors_are_failures() {
        let late = CallError::NoAnswer {
            daemon: r"\\.\pipe\chaveiro-control".to_owned(),
            waited: std::time::Duration::from_secs(10),
        };
        let message = late.to_string();
        assert_eq!(call_error(late), DaemonError::NoAnswer(message));
        assert!(
            matches!(call_error(CallError::Closed), DaemonError::Failed(_)),
            "(closed connection): expected a failure"
        );
        let refusal = ControlError::new(ErrorCode::NotApproved, "denied");
        assert_eq!(call_error(CallError::Refused(refusal.clone())), DaemonError::Refused(refusal));
    }

    /// An endpoint of this test process, named after `label`.
    fn test_endpoint(label: &str) -> Endpoint {
        let name = format!("chaveiro-gui-test-{label}-{}", std::process::id());
        if cfg!(windows) {
            Endpoint::NamedPipe(name)
        } else {
            Endpoint::UnixSocket(std::env::temp_dir().join(name).join("control.sock"))
        }
    }

    /// A daemon on `endpoint` that answers one `request` with `answer`.
    fn answer_once(
        endpoint: &Endpoint,
        request: Request,
        answer: Response,
    ) -> std::thread::JoinHandle<()> {
        let listener = chaveiro_platform::ipc::Listener::bind(endpoint).unwrap();
        std::thread::spawn(move || {
            let mut connection = io::BufReader::new(listener.accept().unwrap());
            let received = chaveiro_proto::read_request(&mut connection).unwrap().unwrap();
            assert_eq!(received.unwrap().request, request);
            chaveiro_proto::write_response(connection.get_mut(), &answer).unwrap();
        })
    }

    fn remove_test_endpoint(endpoint: &Endpoint) {
        if let Endpoint::UnixSocket(path) = endpoint {
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }

    #[test]
    fn a_call_goes_through_a_bounded_connection_and_returns_the_answer() {
        let endpoint = test_endpoint("bounded");
        let answering_daemon = answer_once(&endpoint, Request::Stop, Response::Stopping);

        let answer = ControlDaemon::new(endpoint.clone()).call(&Request::Stop);

        answering_daemon.join().unwrap();
        assert_eq!(answer, Ok(Response::Stopping));
        remove_test_endpoint(&endpoint);
    }

    #[test]
    fn an_unbounded_call_returns_the_answer() {
        let endpoint = test_endpoint("unbounded");
        let answering_daemon = answer_once(&endpoint, Request::Stop, Response::Stopping);

        let answer = ControlDaemon::new(endpoint.clone()).call_unbounded(&Request::Stop);

        answering_daemon.join().unwrap();
        assert_eq!(answer, Ok(Response::Stopping));
        remove_test_endpoint(&endpoint);
    }

    #[test]
    fn errors_read_as_the_daemon_wrote_them() {
        let refusal = DaemonError::Refused(ControlError::new(ErrorCode::NotApproved, "denied"));
        assert_eq!(refusal.to_string(), "denied");
        assert_eq!(DaemonError::Failed("broken".into()).to_string(), "broken");
        assert_eq!(DaemonError::NoAnswer("late".into()).to_string(), "late");
        let absent = DaemonError::NotRunning { endpoint: "/run/x.sock".into() };
        assert_eq!(
            absent.to_string(),
            "(control endpoint /run/x.sock): expected the agent | received: nothing listens"
        );
    }
}
