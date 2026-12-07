// SPDX-License-Identifier: GPL-3.0-or-later

//! The control channel: what the CLI and the GUI ask of the daemon.
//!
//! The endpoint can be opened by the user's own processes only, like the agent's. Nothing
//! here hands out a secret: these requests show state, lock, reload and stop.

use std::io::{self, BufReader};
use std::sync::Arc;

use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::PromptMode;
use chaveiro_platform::ipc::{Listener, Stream};
use chaveiro_prompt_proto::KeySource;
use chaveiro_proto::{
    ControlError, DaemonStatus, ErrorCode, Problem, Request, Response, SshKey, SshKeyPolicy,
    SshKeySource, SshKeyState, read_request, write_response,
};
use chaveiro_ssh::agent::{KeyState, KeyStatus};

use crate::acceptor::accept_each;
use crate::daemon::{DaemonState, StopReason};
use crate::diagnostics;
use crate::hardening;
use crate::keys::KeyProblem;
use crate::timestamp::rfc3339_utc;

/// Control connections served at once: a GUI, a few CLI calls, and room to spare.
const MAX_CONNECTIONS: usize = 16;

/// The most audit records one request returns. A client that wants more reads the file.
const MAX_AUDIT_RECORDS: u32 = 10_000;

/// Accepts control connections on `listener` until it fails for good.
pub(crate) fn serve_control(listener: &Listener, state: &Arc<DaemonState>) -> io::Error {
    let state = Arc::clone(state);
    accept_each(listener, "control-connection", MAX_CONNECTIONS, move |stream| {
        serve_connection(stream, &state);
    })
}

/// Answers the requests of one client until it disconnects.
fn serve_connection(stream: Stream, state: &DaemonState) {
    let mut stream = BufReader::new(stream);
    loop {
        let request = match read_request(&mut stream) {
            Ok(Some(request)) => request,
            Ok(None) => return,
            Err(error) => {
                diagnostics::warning(format_args!("control connection closed: {error}"));
                return;
            }
        };
        let response = match &request {
            Ok(request) => respond(state, request),
            Err(error) => Response::Error(error.clone()),
        };
        if write_response(stream.get_mut(), &response).is_err() {
            return;
        }
        if matches!(response, Response::Stopping) {
            // Only after the answer is out, so the client hears it.
            state.request_stop(StopReason::Requested);
            return;
        }
    }
}

/// Carries out one request.
pub(crate) fn respond(state: &DaemonState, request: &Request) -> Response {
    match request {
        Request::Status => Response::Status(Box::new(status(state))),
        Request::SshKeys => {
            Response::SshKeys { keys: state.agent.statuses().iter().map(ssh_key).collect() }
        }
        Request::SshLock { key } => lock(state, key.as_deref()),
        Request::Reload => match state.reload() {
            Ok(keys) => Response::Reloaded {
                keys: count(keys),
                problems: problems(&state.problems(), Vec::new()),
            },
            Err(error) => Response::Error(ControlError::new(
                ErrorCode::InvalidConfiguration,
                format!("{error}\nThe daemon keeps the configuration it had."),
            )),
        },
        Request::AuditTail { limit } => {
            let limit = usize::try_from((*limit).min(MAX_AUDIT_RECORDS)).unwrap_or(usize::MAX);
            match state.audit.recent(limit) {
                Ok(records) => Response::AuditTail { records },
                Err(error) => Response::Error(ControlError::new(
                    ErrorCode::Failed,
                    format!("(audit log): expected a readable log | received: {error}"),
                )),
            }
        }
        Request::Stop => Response::Stopping,
    }
}

fn count(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

/// The key problems, then what is wrong with the daemon's own protection.
fn problems(keys: &[KeyProblem], hardening: Vec<String>) -> Vec<Problem> {
    keys.iter()
        .map(|problem| Problem { subject: problem.name.clone(), message: problem.message.clone() })
        .chain(
            hardening
                .into_iter()
                .map(|message| Problem { subject: "hardening".to_owned(), message }),
        )
        .collect()
}

fn status(state: &DaemonState) -> DaemonStatus {
    let keys = state.agent.statuses();
    let paths = &state.options.paths;
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        started: rfc3339_utc(state.started),
        uptime_seconds: state.uptime().as_secs(),
        config_file: state.options.config_file.display().to_string(),
        agent_endpoint: paths.agent.to_string(),
        identity_agent: paths.agent.identity_agent(),
        wsl_endpoint: paths.wsl.as_ref().map(ToString::to_string),
        prompter: state.prompter.display().to_string(),
        prompter_available: state.agent.prompter() != Prompter::Unavailable,
        keys: count(keys.len()),
        unlocked_keys: count(
            keys.iter().filter(|key| matches!(key.state, KeyState::Unlocked { .. })).count(),
        ),
        hardening: hardening::measures_in_effect(),
        problems: problems(&state.problems(), hardening::problems()),
    }
}

fn lock(state: &DaemonState, key: Option<&str>) -> Response {
    if let Some(name) = key {
        let served: Vec<String> =
            state.agent.statuses().into_iter().map(|status| status.name).collect();
        if !served.iter().any(|served| served == name) {
            let expected =
                if served.is_empty() { "no key is served".to_owned() } else { served.join(" | ") };
            return Response::Error(ControlError::new(
                ErrorCode::UnknownKey,
                format!("(key): expected one of: {expected} | received: {name:?}"),
            ));
        }
    }
    Response::SshLocked { locked: count(state.agent.lock(key)) }
}

/// A key as the control channel shows it, policy values in configuration syntax.
fn ssh_key(status: &KeyStatus) -> SshKey {
    let policy = &status.policy;
    SshKey {
        name: status.name.clone(),
        fingerprint: status.public.fingerprint.clone(),
        algorithm: status.public.algorithm.clone(),
        // A key the agent serves has a blob that decoded once already.
        public_key: status.public.authorized_keys_line(&status.name).unwrap_or_default(),
        source: match status.kind {
            KeySource::File => SshKeySource::File,
            KeySource::Vault => SshKeySource::Vault,
        },
        state: match status.state {
            KeyState::Locked => SshKeyState::Locked,
            KeyState::Unlocked { remaining } => SshKeyState::Unlocked {
                remaining_seconds: remaining.map(|remaining| remaining.as_secs()),
            },
        },
        policy: SshKeyPolicy {
            gate: policy.gate.to_string(),
            retain: policy.retain.to_string(),
            max_retain: policy.max_retain.to_string(),
            relock_on: policy.relock_on.iter().map(ToString::to_string).collect(),
            origins: policy.origins.iter().map(ToString::to_string).collect(),
            gui_only: policy.prompt == PromptMode::GuiOnly,
            burst: policy.burst,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Write};

    use chaveiro_proto::CallError;

    use super::*;
    use crate::daemon::Daemon;
    use crate::daemon::tests::{PASSPHRASE_SCRIPT, Sandbox, config_with_key, scripted};

    fn refusal(result: Result<Response, CallError>) -> ControlError {
        match result {
            Err(CallError::Refused(error)) => error,
            other => panic!("expected a refusal | received: {other:?}"),
        }
    }

    #[test]
    fn status_describes_the_running_daemon() {
        let config =
            format!("{}\n[keys.gone]\npath = \"~/no-such-file\"\n", config_with_key("work"));
        let sandbox = Sandbox::new("control-status", &config);
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();

        let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(status.pid, std::process::id());
        assert!(status.started.ends_with('Z'), "received: {}", status.started);
        assert_eq!(status.config_file, sandbox.options.config_file.display().to_string());
        assert_eq!(status.agent_endpoint, sandbox.options.paths.agent.to_string());
        assert_eq!(status.identity_agent, sandbox.options.paths.agent.identity_agent());
        assert!(status.prompter.contains("scripted_prompter"), "received: {}", status.prompter);
        assert!(status.prompter_available);
        assert_eq!((status.keys, status.unlocked_keys), (1, 0));
        assert_eq!(status.problems.len(), 1);
        assert_eq!(status.problems[0].subject, "gone");
        // A test process is not hardened: the measures cannot be undone.
        assert_eq!(status.hardening, [] as [String; 0]);
    }

    #[test]
    fn problems_list_the_keys_and_then_the_hardening() {
        let keys = [KeyProblem { name: "gone".into(), message: "no such file".into() }];
        let listed = problems(&keys, vec!["(not_dumpable): expected it to apply".into()]);

        let pairs: Vec<(&str, &str)> = listed
            .iter()
            .map(|problem| (problem.subject.as_str(), problem.message.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [("gone", "no such file"), ("hardening", "(not_dumpable): expected it to apply")]
        );
    }

    #[test]
    fn keys_show_state_and_policy_and_lock_on_request() {
        let sandbox = Sandbox::new("control-keys", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();
        let keys = |control: &mut chaveiro_proto::Client<Stream>| match control
            .call(&Request::SshKeys)
            .unwrap()
        {
            Response::SshKeys { keys } => keys,
            other => panic!("expected the keys | received: {other:?}"),
        };

        let listed = keys(&mut control);
        assert_eq!(listed.len(), 1);
        let key = &listed[0];
        assert_eq!((key.name.as_str(), key.algorithm.as_str()), ("work", "ED25519"));
        assert_eq!(key.source, SshKeySource::File);
        assert_eq!(key.state, SshKeyState::Locked);
        assert!(key.fingerprint.starts_with("SHA256:"), "received: {}", key.fingerprint);
        assert!(key.public_key.starts_with("ssh-ed25519 AAAA"), "received: {}", key.public_key);
        assert!(key.public_key.ends_with(" work"), "received: {}", key.public_key);
        assert_eq!(key.policy.gate, "none");
        assert_eq!(key.policy.origins, ["local"]);

        // One signature unlocks the key; the same connection sees the change.
        assert_eq!(sandbox.sign_a_file()[0], 14);
        assert!(matches!(keys(&mut control)[0].state, SshKeyState::Unlocked { .. }));

        let locked = control.call(&Request::SshLock { key: Some("work".into()) }).unwrap();
        assert_eq!(locked, Response::SshLocked { locked: 1 });
        assert_eq!(keys(&mut control)[0].state, SshKeyState::Locked);
        // Nothing is left to lock.
        assert_eq!(
            control.call(&Request::SshLock { key: None }).unwrap(),
            Response::SshLocked { locked: 0 }
        );
    }

    #[test]
    fn locking_an_unknown_key_names_the_served_ones() {
        let sandbox = Sandbox::new("control-unknown", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let error = refusal(sandbox.control().call(&Request::SshLock { key: Some("wrok".into()) }));
        assert_eq!(error.code, ErrorCode::UnknownKey);
        assert_eq!(error.message, "(key): expected one of: work | received: \"wrok\"");
    }

    #[test]
    fn reload_applies_a_new_configuration_and_refuses_a_broken_one() {
        let sandbox = Sandbox::new("control-reload", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();
        assert_eq!(sandbox.sign_a_file()[0], 14);

        // A second name for the same file, a key that does not load, and new settings.
        sandbox.write_config(&format!(
            "{}\n[keys.gone]\npath = \"~/no-such-file\"\n",
            config_with_key("work").replace("[agent]", "[agent]\nburst = \"45s\"")
        ));
        let Response::Reloaded { keys, problems } = control.call(&Request::Reload).unwrap() else {
            panic!("expected a reload");
        };
        assert_eq!(keys, 1);
        assert_eq!(problems.len(), 1, "received: {problems:?}");
        assert_eq!(problems[0].subject, "gone");
        assert_eq!(daemon.agent().settings().burst.as_secs(), 45);
        // The key that is in both configurations stayed unlocked.
        assert_eq!(daemon.agent().statuses().len(), 1);
        assert!(matches!(daemon.agent().statuses()[0].state, KeyState::Unlocked { .. }));

        // A broken file changes nothing and says what is wrong with it.
        sandbox.write_config("[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\n");
        let error = refusal(control.call(&Request::Reload));
        assert_eq!(error.code, ErrorCode::InvalidConfiguration);
        assert!(error.message.contains("keys.work.gate"), "received: {error}");
        assert!(error.message.ends_with("keeps the configuration it had."), "received: {error}");
        assert_eq!(daemon.agent().settings().burst.as_secs(), 45);
        assert_eq!(daemon.agent().statuses().len(), 1);
    }

    #[test]
    fn reload_reports_a_prompter_change_that_needs_a_restart() {
        let sandbox = Sandbox::new("control-prompter", &config_with_key("work"));
        let _daemon = Daemon::start(&sandbox.options).unwrap();
        sandbox.write_config("[agent]\nprompter = \"~/another-prompter\"\n");
        let Response::Reloaded { keys, problems } =
            sandbox.control().call(&Request::Reload).unwrap()
        else {
            panic!("expected a reload");
        };
        assert_eq!(keys, 0);
        assert_eq!(problems.len(), 1, "received: {problems:?}");
        assert_eq!(problems[0].subject, "agent.prompter");
        assert!(problems[0].message.contains("until it is restarted"), "{}", problems[0].message);
    }

    #[test]
    fn audit_tail_returns_the_newest_records_oldest_first() {
        let sandbox = Sandbox::new("control-audit", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();
        for _ in 0..3 {
            assert_eq!(sandbox.sign_a_file()[0], 14);
        }
        let Response::AuditTail { records } =
            control.call(&Request::AuditTail { limit: 2 }).unwrap()
        else {
            panic!("expected audit records");
        };
        assert_eq!(records.len(), 2);
        assert!(records[0].time <= records[1].time);
        // The first of the three, the one approved with the passphrase, is not among them.
        for record in &records {
            assert_eq!(record.event.approval.as_deref(), Some("none"));
            assert_eq!(record.event.subject.as_deref(), Some("work"));
        }
    }

    #[test]
    fn stop_is_answered_before_the_daemon_ends() {
        let sandbox = Sandbox::new("control-stop", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        assert_eq!(sandbox.control().call(&Request::Stop).unwrap(), Response::Stopping);
        let reason = daemon.wait();
        assert!(matches!(reason, StopReason::Requested), "received: {reason}");
    }

    #[test]
    fn request_this_daemon_cannot_serve_is_refused_and_the_connection_goes_on() {
        let sandbox = Sandbox::new("control-refuse", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut stream = BufReader::new(Stream::connect(&sandbox.options.paths.control).unwrap());
        let mut exchange = |line: &str| {
            stream.get_mut().write_all(format!("{line}\n").as_bytes()).unwrap();
            let mut answer = String::new();
            stream.read_line(&mut answer).unwrap();
            answer
        };
        let newer = exchange(r#"{"version":2,"request":"status"}"#);
        assert!(newer.contains(r#""code":"unsupported-version""#), "received: {newer}");
        let unknown = exchange(r#"{"version":1,"request":"teleport"}"#);
        assert!(unknown.contains(r#""code":"unknown-request""#), "received: {unknown}");
        let served = exchange(r#"{"version":1,"request":"ssh-lock"}"#);
        assert_eq!(served, "{\"response\":\"ssh-locked\",\"locked\":0}\n");
    }
}
