// SPDX-License-Identifier: GPL-3.0-or-later

//! Talking to the daemon off the window's thread.
//!
//! The window never waits on the daemon. A [`Watcher`] thread holds a subscription to the
//! daemon's events, and a [`Poller`] thread asks how the daemon is doing when an event says
//! something changed, or at a cadence the window sets when the daemon sends no events.
//! Every action the user takes runs as a [`Job`] on a thread of its own: an unlock or a field behind a confirmation can take as long as the
//! user takes to answer the daemon's dialog. Results come back as [`Event`]s through a
//! sink, which the executable points at the window's event loop and tests at a channel.
//! Plain threads and channels: there is no async runtime in the workspace.

use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use chaveiro_proto::{
    DaemonStatus, ErrorCode, Event as DaemonEvent, Request, Response, SshKey, SshKeyPolicy,
};

use crate::activity::REQUESTED_RECORDS;
use crate::daemon::{Daemon, DaemonError};

/// Where results go. Called from worker threads.
pub type EventSink = Arc<dyn Fn(Event) + Send + Sync>;

/// Why a field is fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldPurpose {
    /// To put it on the clipboard.
    Copy,
    /// To show it in the window.
    Reveal,
}

/// Something the user asked of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// The items of the vault.
    FetchItems,
    /// A login; the daemon asks for the master password in its dialog.
    Login {
        /// The account; `None` takes the configured one.
        email: Option<String>,
    },
    /// An unlock; the daemon asks for the master password in its dialog.
    Unlock,
    /// Locks the vault.
    Lock,
    /// Brings the vault from the server.
    Sync,
    /// One field of one item.
    GetField {
        /// The item's full id.
        item_id: String,
        /// The field, as `vault-get` names it.
        field: String,
        /// What the value is for.
        purpose: FieldPurpose,
        /// Whether the daemon may open its dialog for it. False for a fetch the user did not
        /// ask for, a one-time code refreshing by itself: what would need a dialog is
        /// refused instead.
        prompt: bool,
    },
    /// Locks one SSH key, or all of them.
    LockKeys {
        /// The key's name; `None` for every key.
        key: Option<String>,
    },
    /// Unlocks one SSH key for the time its policy keeps it; the daemon asks for its
    /// secret in its dialog.
    UnlockKey {
        /// The key's name.
        key: String,
    },
    /// Gives a key a new policy; the daemon asks in its dialog and writes its
    /// configuration.
    SetPolicy {
        /// The key's name.
        key: String,
        /// The whole policy, boxed to keep every job small.
        policy: Box<SshKeyPolicy>,
    },
    /// The newest records of the audit log.
    FetchActivity,
}

impl Job {
    /// The request that carries the job out.
    #[must_use]
    pub fn request(&self) -> Request {
        match self {
            // In the background, after an unlock or a change: a vault locked meanwhile is
            // refused rather than asking for the master password out of the blue.
            Self::FetchItems => Request::VaultItems { search: None, prompt: false },
            Self::Login { email } => {
                Request::VaultLogin { email: email.clone(), accept_kdf_change: false }
            }
            Self::Unlock => Request::VaultUnlock,
            Self::Lock => Request::VaultLock,
            Self::Sync => Request::VaultSync,
            Self::GetField { item_id, field, prompt, .. } => {
                Request::VaultGet { item: item_id.clone(), field: field.clone(), prompt: *prompt }
            }
            Self::LockKeys { key } => Request::SshLock { key: key.clone() },
            Self::UnlockKey { key } => Request::SshUnlock { key: key.clone(), keep_for: None },
            Self::SetPolicy { key, policy } => {
                Request::SshSetPolicy { key: key.clone(), policy: (**policy).clone() }
            }
            // One more than the window keeps, to know whether the log holds older ones.
            Self::FetchActivity => Request::AuditTail { limit: REQUESTED_RECORDS },
        }
    }
}

/// What the workers report.
#[derive(Debug)]
pub enum Event {
    /// The daemon answered a poll. `keys` is `None` when the key list could not be read.
    Polled {
        /// The answer to `status`.
        status: Box<DaemonStatus>,
        /// The answer to `ssh-keys`.
        keys: Option<Vec<SshKey>>,
    },
    /// A poll found no daemon, or one that failed to answer.
    Unreachable {
        /// Why.
        error: DaemonError,
    },
    /// A job ended.
    Finished {
        /// The job.
        job: Job,
        /// The daemon's answer.
        outcome: Result<Response, DaemonError>,
    },
    /// A subscription to the daemon's events is open.
    Watching {
        /// The daemon took this process for the window it started.
        window: bool,
    },
    /// The daemon sent an event.
    Changed(DaemonEvent),
    /// The subscription ended: the daemon stopped, or dropped this subscriber. The
    /// [`Watcher`] subscribes again shortly.
    WatchEnded,
    /// Subscribing failed; the [`Watcher`] tries again later.
    WatchFailed {
        /// Why.
        error: DaemonError,
    },
    /// The daemon is older than events. The [`Watcher`] has ended; polling is all there is.
    WatchUnsupported,
}

/// Asks the daemon how it is doing, and returns the event that says so.
pub fn poll_once(daemon: &dyn Daemon) -> Event {
    match daemon.call(&Request::Status) {
        Ok(Response::Status(status)) => {
            let keys = match daemon.call(&Request::SshKeys) {
                Ok(Response::SshKeys { keys }) => Some(keys),
                _ => None,
            };
            Event::Polled { status, keys }
        }
        Ok(_) => Event::Unreachable {
            error: DaemonError::Failed(
                "(control response): expected the answer to \"status\" | received: an answer of another kind".to_owned(),
            ),
        },
        Err(error) => Event::Unreachable { error },
    }
}

/// Runs `job` against `daemon` on a thread of its own and reports through `sink`.
pub fn start_job(daemon: &Arc<dyn Daemon>, job: Job, sink: &EventSink) {
    let daemon = Arc::clone(daemon);
    let thread_sink = Arc::clone(sink);
    let job_for_thread = job.clone();
    let spawned = thread::Builder::new().name("chaveiro-gui-job".to_owned()).spawn(move || {
        let outcome = daemon.call(&job_for_thread.request());
        thread_sink(Event::Finished { job: job_for_thread, outcome });
    });
    if let Err(error) = spawned {
        sink(Event::Finished {
            outcome: Err(DaemonError::Failed(format!(
                "(job thread): expected it to start | received: {error}"
            ))),
            job,
        });
    }
}

enum PollerControl {
    Now,
    Cadence(Option<Duration>),
}

/// A thread that polls the daemon. It polls once at start, then every cadence, and at once
/// when asked. Without a cadence it polls only when asked, and sleeps meanwhile. It ends
/// when the `Poller` is dropped.
pub struct Poller {
    control: Sender<PollerControl>,
}

impl Poller {
    /// Starts polling `daemon` every `cadence`, or only when asked if it is `None`.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start(
        daemon: Arc<dyn Daemon>,
        sink: EventSink,
        cadence: Option<Duration>,
    ) -> Result<Self, String> {
        let (control, requests) = mpsc::channel();
        thread::Builder::new()
            .name("chaveiro-gui-poll".to_owned())
            .spawn(move || {
                let mut cadence = cadence;
                loop {
                    sink(poll_once(daemon.as_ref()));
                    let request = match cadence {
                        Some(cadence) => requests.recv_timeout(cadence),
                        None => requests.recv().map_err(|_| RecvTimeoutError::Disconnected),
                    };
                    match request {
                        Ok(PollerControl::Now) | Err(RecvTimeoutError::Timeout) => {}
                        Ok(PollerControl::Cadence(new)) => cadence = new,
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .map_err(|error| format!("(poll thread): expected it to start | received: {error}"))?;
        Ok(Self { control })
    }

    /// Polls now, without waiting for the cadence.
    pub fn poll_now(&self) {
        let _ = self.control.send(PollerControl::Now);
    }

    /// Polls every `cadence` from now on, or only when asked; the change itself polls once.
    pub fn set_cadence(&self, cadence: Option<Duration>) {
        let _ = self.control.send(PollerControl::Cadence(cadence));
    }
}

/// How long the [`Watcher`] waits before it subscribes again after a failure; it doubles
/// up to [`RESUBSCRIBE_AT_MOST`] while the daemon stays away.
pub const RESUBSCRIBE_AFTER: Duration = Duration::from_secs(1);

/// The longest wait between two subscriptions.
pub const RESUBSCRIBE_AT_MOST: Duration = Duration::from_secs(30);

/// A thread that holds a subscription to the daemon's events and reports each one. It
/// subscribes again when the subscription ends or fails, and ends for good on a daemon
/// that does not know events.
///
/// Dropping the `Watcher` ends the thread at its next wait. A thread waiting for the next
/// event stays until the daemon sends one or closes the connection; it holds nothing but
/// the connection.
pub struct Watcher {
    _stop: Sender<()>,
}

impl Watcher {
    /// Starts watching `daemon`.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start(daemon: Arc<dyn Daemon>, sink: EventSink) -> Result<Self, String> {
        let (stop, stopped) = mpsc::channel::<()>();
        thread::Builder::new()
            .name("chaveiro-gui-watch".to_owned())
            .spawn(move || {
                let mut wait = RESUBSCRIBE_AFTER;
                loop {
                    match watch_once(daemon.as_ref(), sink.as_ref()) {
                        WatchOutcome::Ended => wait = RESUBSCRIBE_AFTER,
                        WatchOutcome::Failed => {}
                        WatchOutcome::Unsupported => return,
                    }
                    if stopped.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                        return;
                    }
                    wait = wait.saturating_mul(2).min(RESUBSCRIBE_AT_MOST);
                }
            })
            .map_err(|error| format!("(watch thread): expected it to start | received: {error}"))?;
        Ok(Self { _stop: stop })
    }
}

/// How one subscription went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchOutcome {
    /// It was open, and has ended.
    Ended,
    /// It could not be opened.
    Failed,
    /// The daemon does not know events.
    Unsupported,
}

/// Subscribes once and reports every event until the subscription ends.
fn watch_once(daemon: &dyn Daemon, sink: &(dyn Fn(Event) + Send + Sync)) -> WatchOutcome {
    match daemon.watch() {
        Ok(mut feed) => {
            sink(Event::Watching { window: feed.is_window() });
            while let Ok(Some(event)) = feed.next_event() {
                sink(Event::Changed(event));
            }
            sink(Event::WatchEnded);
            WatchOutcome::Ended
        }
        Err(DaemonError::Refused(refusal)) if refusal.code == ErrorCode::UnknownRequest => {
            sink(Event::WatchUnsupported);
            WatchOutcome::Unsupported
        }
        Err(error) => {
            sink(Event::WatchFailed { error });
            WatchOutcome::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::Receiver;

    use chaveiro_proto::{ControlError, ErrorCode};

    use super::*;
    use crate::fixture::FixtureDaemon;

    /// A daemon that answers each request with what a closure says and counts calls.
    struct ScriptedDaemon {
        calls: Mutex<Vec<String>>,
        answer: fn(&Request) -> Result<Response, DaemonError>,
    }

    impl Daemon for ScriptedDaemon {
        fn call(&self, request: &Request) -> Result<Response, DaemonError> {
            self.calls.lock().unwrap().push(request.name().to_owned());
            (self.answer)(request)
        }

        /// As a daemon older than events.
        fn watch(&self) -> Result<Box<dyn crate::daemon::EventFeed>, DaemonError> {
            self.calls.lock().unwrap().push("watch".to_owned());
            Err(DaemonError::Refused(ControlError::new(ErrorCode::UnknownRequest, "watch")))
        }
    }

    fn fixture(name: &str) -> Arc<FixtureDaemon> {
        let directory =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name);
        Arc::new(FixtureDaemon::open(&directory).unwrap())
    }

    fn next(events: &Receiver<Event>) -> Event {
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(event) => event,
            Err(error) => panic!("(watcher): expected an event within 5 s | received: {error}"),
        }
    }

    #[test]
    fn the_watcher_reports_events_and_subscribes_again_after_the_daemon_stops() {
        let daemon = fixture("vault");
        let (sink, events) = channel_sink();
        let _watcher = Watcher::start(Arc::clone(&daemon) as Arc<dyn Daemon>, sink).unwrap();
        assert!(matches!(next(&events), Event::Watching { window: false }));
        daemon.call(&Request::SshLock { key: None }).unwrap();
        assert!(matches!(next(&events), Event::Changed(DaemonEvent::SshKeys)));
        // The lock is in the audit log.
        assert!(matches!(next(&events), Event::Changed(DaemonEvent::Audit)));
        daemon.call(&Request::Stop).unwrap();
        assert!(matches!(next(&events), Event::Changed(DaemonEvent::Stopping)));
        assert!(matches!(next(&events), Event::WatchEnded));
        // The fixture is still there after its stop: the next subscription opens.
        assert!(matches!(next(&events), Event::Watching { window: false }));
    }

    #[test]
    fn the_watcher_ends_on_an_old_daemon_and_retries_an_absent_one() {
        let (sink, events) = channel_sink();
        let _old = Watcher::start(fixture("old-agent"), Arc::clone(&sink)).unwrap();
        assert!(matches!(next(&events), Event::WatchUnsupported));

        let (sink, events) = channel_sink();
        let _absent = Watcher::start(fixture("absent"), sink).unwrap();
        assert!(matches!(
            next(&events),
            Event::WatchFailed { error: DaemonError::NotRunning { .. } }
        ));
        assert!(matches!(
            next(&events),
            Event::WatchFailed { error: DaemonError::NotRunning { .. } }
        ));
    }

    #[test]
    fn one_subscription_reports_unsupported_for_an_unknown_request_only() {
        let old = ScriptedDaemon { calls: Mutex::default(), answer: |_| Ok(Response::Stopping) };
        let (sink, events) = channel_sink();
        assert_eq!(watch_once(&old, sink.as_ref()), WatchOutcome::Unsupported);
        assert!(matches!(next(&events), Event::WatchUnsupported));
        assert_eq!(*old.calls.lock().unwrap(), ["watch"]);
    }

    fn channel_sink() -> (EventSink, Receiver<Event>) {
        let (sender, receiver) = mpsc::channel();
        let sender = Mutex::new(sender);
        (Arc::new(move |event| drop(sender.lock().unwrap().send(event))), receiver)
    }

    fn standard_fixture() -> Arc<dyn Daemon> {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
        Arc::new(FixtureDaemon::open(&directory).unwrap())
    }

    #[test]
    fn a_poll_reads_the_status_and_the_keys() {
        let Event::Polled { status, keys } = poll_once(standard_fixture().as_ref()) else {
            panic!("expected a poll result");
        };
        assert!(status.vault.is_some());
        assert!(keys.is_some_and(|keys| !keys.is_empty()));
    }

    #[test]
    fn a_poll_without_a_daemon_or_with_a_strange_answer_is_unreachable() {
        let absent = ScriptedDaemon {
            calls: Mutex::default(),
            answer: |_| Err(DaemonError::NotRunning { endpoint: "e".into() }),
        };
        assert!(matches!(
            poll_once(&absent),
            Event::Unreachable { error: DaemonError::NotRunning { .. } }
        ));
        assert_eq!(
            *absent.calls.lock().unwrap(),
            ["status"],
            "(poll): expected no key request after a failed status"
        );

        let strange =
            ScriptedDaemon { calls: Mutex::default(), answer: |_| Ok(Response::Stopping) };
        let Event::Unreachable { error } = poll_once(&strange) else {
            panic!("expected unreachable")
        };
        assert!(error.to_string().contains("expected the answer to \"status\""), "{error}");
    }

    #[test]
    fn a_job_reports_its_outcome() {
        let daemon: Arc<dyn Daemon> = Arc::new(ScriptedDaemon {
            calls: Mutex::default(),
            answer: |_| {
                Err(DaemonError::Refused(ControlError::new(ErrorCode::NotApproved, "denied")))
            },
        });
        let (sink, events) = channel_sink();
        start_job(&daemon, Job::Unlock, &sink);
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(Event::Finished { job: Job::Unlock, outcome: Err(DaemonError::Refused(error)) }) => {
                assert_eq!(error.code, ErrorCode::NotApproved);
            }
            other => panic!("expected the unlock to finish refused | received: {other:?}"),
        }
    }

    #[test]
    fn the_poller_polls_at_start_and_when_asked() {
        let (sink, events) = channel_sink();
        let poller =
            Poller::start(standard_fixture(), sink, Some(Duration::from_secs(3600))).unwrap();
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        poller.poll_now();
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        poller.set_cadence(None);
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        // Without a cadence it polls only when asked.
        assert!(events.recv_timeout(Duration::from_millis(200)).is_err());
        poller.poll_now();
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        drop(poller);
    }

    #[test]
    fn each_job_sends_its_request() {
        let cases = [
            (Job::FetchItems, "vault-items"),
            (Job::Login { email: None }, "vault-login"),
            (Job::Unlock, "vault-unlock"),
            (Job::Lock, "vault-lock"),
            (Job::Sync, "vault-sync"),
            (
                Job::GetField {
                    item_id: "1".into(),
                    field: "password".into(),
                    purpose: FieldPurpose::Copy,
                    prompt: true,
                },
                "vault-get",
            ),
            (Job::LockKeys { key: None }, "ssh-lock"),
            (Job::UnlockKey { key: "deploy".into() }, "ssh-unlock"),
            (
                Job::SetPolicy {
                    key: "deploy".into(),
                    policy: Box::new(SshKeyPolicy {
                        gate: "confirm".into(),
                        retain: "8h".into(),
                        max_retain: "8h".into(),
                        relock_on: Vec::new(),
                        origins: vec!["local".into()],
                        gui_only: false,
                        burst: true,
                    }),
                },
                "ssh-set-policy",
            ),
            (Job::FetchActivity, "audit-tail"),
        ];
        for (job, name) in cases {
            assert_eq!(job.request().name(), name, "job {job:?}");
        }
        // Only what the user asked for may open the daemon's dialog.
        assert_eq!(Job::FetchItems.request(), Request::VaultItems { search: None, prompt: false });
        let refresh = Job::GetField {
            item_id: "1".into(),
            field: "totp".into(),
            purpose: FieldPurpose::Reveal,
            prompt: false,
        };
        assert_eq!(
            refresh.request(),
            Request::VaultGet { item: "1".into(), field: "totp".into(), prompt: false }
        );
        assert_eq!(
            Job::FetchActivity.request(),
            Request::AuditTail { limit: 501 },
            "(activity fetch): expected one record past the 500 the window keeps"
        );
        assert_eq!(
            Job::Login { email: Some("ana@example.com".into()) }.request(),
            Request::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: false }
        );
    }
}
