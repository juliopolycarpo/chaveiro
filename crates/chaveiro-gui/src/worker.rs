// SPDX-License-Identifier: GPL-3.0-or-later

//! Talking to the daemon off the window's thread.
//!
//! The window never waits on the daemon. A [`Poller`] thread asks how the daemon is doing at
//! a cadence the window sets, and every action the user takes runs as a [`Job`] on a
//! thread of its own: an unlock or a field behind a confirmation can take as long as the
//! user takes to answer the daemon's dialog. Results come back as [`Event`]s through a
//! sink, which the executable points at the window's event loop and tests at a channel.
//! Plain threads and channels: there is no async runtime in the workspace.

use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_proto::{DaemonStatus, Request, Response, SshKey};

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
    },
    /// Locks one SSH key, or all of them.
    LockKeys {
        /// The key's name; `None` for every key.
        key: Option<String>,
    },
}

impl Job {
    /// The request that carries the job out.
    #[must_use]
    pub fn request(&self) -> Request {
        match self {
            Self::FetchItems => Request::VaultItems { search: None, prompt: true },
            Self::Login { email } => {
                Request::VaultLogin { email: email.clone(), accept_kdf_change: false }
            }
            Self::Unlock => Request::VaultUnlock,
            Self::Lock => Request::VaultLock,
            Self::Sync => Request::VaultSync,
            Self::GetField { item_id, field, .. } => {
                Request::VaultGet { item: item_id.clone(), field: field.clone(), prompt: true }
            }
            Self::LockKeys { key } => Request::SshLock { key: key.clone() },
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
        /// How long the answer took: a field answered faster than the daemon's dialog can
        /// be answered was released without one.
        took: Duration,
    },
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
        let started = Instant::now();
        let outcome = daemon.call(&job_for_thread.request());
        thread_sink(Event::Finished { job: job_for_thread, outcome, took: started.elapsed() });
    });
    if let Err(error) = spawned {
        sink(Event::Finished {
            outcome: Err(DaemonError::Failed(format!(
                "(job thread): expected it to start | received: {error}"
            ))),
            job,
            took: Duration::ZERO,
        });
    }
}

enum PollerControl {
    Now,
    Cadence(Duration),
}

/// A thread that polls the daemon. It polls once at start, then every cadence, and at once
/// when asked. It ends when the `Poller` is dropped.
pub struct Poller {
    control: Sender<PollerControl>,
}

impl Poller {
    /// Starts polling `daemon` every `cadence`.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start(
        daemon: Arc<dyn Daemon>,
        sink: EventSink,
        cadence: Duration,
    ) -> Result<Self, String> {
        let (control, requests) = mpsc::channel();
        thread::Builder::new()
            .name("chaveiro-gui-poll".to_owned())
            .spawn(move || {
                let mut cadence = cadence;
                loop {
                    sink(poll_once(daemon.as_ref()));
                    match requests.recv_timeout(cadence) {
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

    /// Polls every `cadence` from now on; the change itself polls once.
    pub fn set_cadence(&self, cadence: Duration) {
        let _ = self.control.send(PollerControl::Cadence(cadence));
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
    fn a_job_reports_its_outcome_and_how_long_it_took() {
        let daemon: Arc<dyn Daemon> = Arc::new(ScriptedDaemon {
            calls: Mutex::default(),
            answer: |_| {
                Err(DaemonError::Refused(ControlError::new(ErrorCode::NotApproved, "denied")))
            },
        });
        let (sink, events) = channel_sink();
        start_job(&daemon, Job::Unlock, &sink);
        match events.recv_timeout(Duration::from_secs(5)) {
            Ok(Event::Finished {
                job: Job::Unlock,
                outcome: Err(DaemonError::Refused(error)),
                took,
            }) => {
                assert_eq!(error.code, ErrorCode::NotApproved);
                assert!(took < Duration::from_secs(5));
            }
            other => panic!("expected the unlock to finish refused | received: {other:?}"),
        }
    }

    #[test]
    fn the_poller_polls_at_start_and_when_asked() {
        let (sink, events) = channel_sink();
        let poller = Poller::start(standard_fixture(), sink, Duration::from_secs(3600)).unwrap();
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        poller.poll_now();
        assert!(matches!(events.recv_timeout(Duration::from_secs(5)), Ok(Event::Polled { .. })));
        poller.set_cadence(Duration::from_secs(3600));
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
                },
                "vault-get",
            ),
            (Job::LockKeys { key: None }, "ssh-lock"),
        ];
        for (job, name) in cases {
            assert_eq!(job.request().name(), name, "job {job:?}");
        }
        assert_eq!(
            Job::Login { email: Some("ana@example.com".into()) }.request(),
            Request::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: false }
        );
    }
}
