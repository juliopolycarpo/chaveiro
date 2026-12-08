// SPDX-License-Identifier: GPL-3.0-or-later

//! Carrying out a command against the daemon.

use std::fmt;
use std::io::{Read, Write};

use chaveiro_proto::{CallError, Client, ControlError, ErrorCode, Request, Response, VaultState};

use crate::cli::{Command, KeysFormat};
use crate::render::{self, Style};

/// Why a command produced nothing to print.
#[derive(Debug)]
pub enum Failure {
    /// The call failed, or the daemon refused the request.
    Call(CallError),
    /// A login met key derivation settings the daemon refuses unless told otherwise.
    KdfChanged(ControlError),
    /// The daemon answered with a response of another kind than the request's.
    UnexpectedAnswer {
        /// The request that was sent.
        request: &'static str,
    },
    /// The command is not one the daemon carries out.
    NotForTheDaemon,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(error) => write!(f, "{error}"),
            Self::KdfChanged(refusal) => write!(
                f,
                "{refusal}\nNothing was sent to the server. If you changed these settings in the \
                 web vault yourself, run `chaveiro vault login --accept-kdf-change`; if you did \
                 not, the server may not be the one you think it is."
            ),
            Self::UnexpectedAnswer { request } => write!(
                f,
                "(control response): expected the answer to \"{request}\" | received: an answer of another kind"
            ),
            Self::NotForTheDaemon => {
                f.write_str("(command): expected one the agent carries out | received: a local one")
            }
        }
    }
}

impl From<CallError> for Failure {
    fn from(error: CallError) -> Self {
        Self::Call(error)
    }
}

fn pretty_json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).map_or_else(|_| String::new(), |json| json + "\n")
}

/// What `chaveiro vault unlock` says while the agent's dialog is open: the dialog may be
/// behind other windows, and the command would look stuck.
pub const UNLOCK_NOTICE: &str = "Type the master password in the chaveiro dialog.";

/// What `chaveiro vault login` says while the agent's dialogs are open.
pub const LOGIN_NOTICE: &str = "Type the master password in the chaveiro dialog. \
                                It asks for a code next if the account needs one.";

/// Sends what `command` needs to the daemon and returns the text to print. `notice` is
/// given what the user should read while a request is still being carried out.
///
/// # Errors
///
/// See [`Failure`]. Commands that need no daemon (`help`, `ssh setup`, `autostart`) are
/// [`Failure::NotForTheDaemon`]; the caller handles them before connecting.
pub fn execute<S: Read + Write>(
    command: &Command,
    client: &mut Client<S>,
    style: Style,
    notice: &mut dyn FnMut(&str),
) -> Result<String, Failure> {
    let request = match command {
        Command::Status { .. } => Request::Status,
        Command::SshKeys { .. } => Request::SshKeys,
        Command::SshLock { key } => Request::SshLock { key: key.clone() },
        Command::VaultStatus { .. } => Request::VaultStatus,
        Command::VaultUnlock => {
            // Ask first: an unlocked vault opens no dialog, and a locked one opens it
            // somewhere the user may not be looking.
            match client.call(&Request::VaultStatus)? {
                Response::Vault(vault) if vault.state == VaultState::Unlocked => {
                    return Ok(render::vault_unlocked(&vault, false));
                }
                Response::Vault(vault) if vault.state == VaultState::Locked => {
                    notice(UNLOCK_NOTICE);
                }
                // A logged-out vault: the unlock itself says what is missing.
                Response::Vault(_) => {}
                _ => return Err(Failure::UnexpectedAnswer { request: "vault-status" }),
            }
            Request::VaultUnlock
        }
        Command::VaultLock => Request::VaultLock,
        Command::VaultLogin { email, accept_kdf_change } => {
            let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
                return Err(Failure::UnexpectedAnswer { request: "vault-status" });
            };
            let session_is_good = vault.state != VaultState::LoggedOut && !vault.login_required;
            let same_account = match (email, &vault.account) {
                (Some(asked), Some(held)) => held.eq_ignore_ascii_case(asked.trim()),
                _ => true,
            };
            if session_is_good && same_account {
                return Ok(render::vault_logged_in(&vault, false));
            }
            // Another account than the one on the device opens no dialog: the agent
            // answers that a logout comes first.
            if !session_is_good {
                notice(LOGIN_NOTICE);
            }
            Request::VaultLogin { email: email.clone(), accept_kdf_change: *accept_kdf_change }
        }
        Command::VaultLogout => Request::VaultLogout,
        Command::VaultSync => Request::VaultSync,
        Command::Log { lines, .. } => Request::AuditTail { limit: *lines },
        Command::Reload => Request::Reload,
        Command::Stop => Request::Stop,
        Command::Help | Command::Version | Command::SshSetup | Command::Autostart(_) => {
            return Err(Failure::NotForTheDaemon);
        }
    };
    let response = client.call(&request).map_err(|error| match error {
        CallError::Refused(refusal) if refusal.code == ErrorCode::KdfChanged => {
            Failure::KdfChanged(refusal)
        }
        other => Failure::Call(other),
    })?;
    let text = match (command, response) {
        (Command::Status { json: true }, Response::Status(status)) => pretty_json(&status),
        (Command::Status { json: false }, Response::Status(status)) => {
            render::status(style, &status)
        }
        (Command::SshKeys { format }, Response::SshKeys { keys }) => match format {
            KeysFormat::Table => render::keys_table(style, &keys),
            KeysFormat::Json => pretty_json(&keys),
            KeysFormat::Public => render::public_keys(&keys),
        },
        (Command::SshLock { key }, Response::SshLocked { locked }) => {
            render::locked(key.as_deref(), locked)
        }
        (Command::VaultStatus { json: true }, Response::Vault(vault)) => pretty_json(&vault),
        (Command::VaultStatus { json: false }, Response::Vault(vault)) => {
            render::vault_status(style, &vault)
        }
        (Command::VaultUnlock, Response::Vault(vault)) => render::vault_unlocked(&vault, true),
        (Command::VaultLock, Response::Vault(vault)) => render::vault_locked(&vault),
        (Command::VaultLogin { .. }, Response::Vault(vault)) => {
            render::vault_logged_in(&vault, true)
        }
        (Command::VaultLogout, Response::Vault(_)) => render::vault_logged_out(),
        (Command::VaultSync, Response::Vault(vault)) => render::vault_synced(&vault),
        (Command::Log { json: true, .. }, Response::AuditTail { records }) => {
            render::audit_json_lines(&records)
        }
        (Command::Log { json: false, .. }, Response::AuditTail { records }) => {
            render::audit_table(style, &records)
        }
        (Command::Reload, Response::Reloaded { keys, problems }) => {
            render::reloaded(style, keys, &problems)
        }
        (Command::Stop, Response::Stopping) => {
            "The agent locked its keys and is stopping.\n".to_owned()
        }
        _ => return Err(Failure::UnexpectedAnswer { request: request.name() }),
    };
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use chaveiro_proto::{
        ControlError, DaemonStatus, ErrorCode, Problem, SshKey, SshKeyPolicy, SshKeySource,
        SshKeyState, VaultStatus, write_response,
    };

    use super::*;
    use crate::cli::AutostartAction;

    /// A daemon that answers each request with the next prepared response and keeps what
    /// it was sent.
    struct ScriptedDaemon {
        answers: Cursor<Vec<u8>>,
        received: Vec<u8>,
    }

    impl ScriptedDaemon {
        fn answering(response: &Response) -> Client<Self> {
            Self::answering_each(std::slice::from_ref(response))
        }

        fn answering_each(responses: &[Response]) -> Client<Self> {
            let mut answers = Vec::new();
            for response in responses {
                write_response(&mut answers, response).unwrap();
            }
            Client::new(Self { answers: Cursor::new(answers), received: Vec::new() })
        }
    }

    /// Runs `command` against a daemon that gives `responses` in turn. Returns the result,
    /// what the daemon was sent and what the user was told meanwhile.
    fn converse(
        command: &Command,
        responses: &[Response],
    ) -> (Result<String, Failure>, String, Vec<String>) {
        let mut client = ScriptedDaemon::answering_each(responses);
        let mut notices = Vec::new();
        let result =
            execute(command, &mut client, Style::PLAIN, &mut |text| notices.push(text.to_owned()));
        (result, String::from_utf8(client.into_inner().received).unwrap(), notices)
    }

    fn sample_vault(state: VaultState) -> VaultStatus {
        VaultStatus {
            server: "https://vault.example.com".into(),
            state,
            account: (state != VaultState::LoggedOut).then(|| "ana@example.com".into()),
            login_required: false,
            reason: None,
            ssh_keys: 2,
            synced_seconds_ago: None,
            sync_problem: None,
        }
    }

    #[test]
    fn vault_unlock_tells_the_user_where_to_type_and_then_what_happened() {
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, notices) =
            converse(&Command::VaultUnlock, &[locked.clone(), unlocked.clone()]);
        assert_eq!(result.unwrap(), "Vault unlocked: ana@example.com, 2 SSH keys at hand.\n");
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"vault-status\"}\n{\"version\":1,\"request\":\"vault-unlock\"}\n"
        );
        assert_eq!(notices, [UNLOCK_NOTICE]);

        // An unlocked vault opens no dialog: nothing more is asked of the daemon.
        let (result, sent, notices) = converse(&Command::VaultUnlock, &[unlocked]);
        assert_eq!(result.unwrap(), "The vault is already unlocked.\n");
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");
        assert!(notices.is_empty(), "received: {notices:?}");

        // A refusal after the dialog is the failure.
        let refused = Response::Error(ControlError::new(
            ErrorCode::NotApproved,
            "(vault unlock): expected the master password in the dialog | received: the dialog was denied",
        ));
        let (result, _, notices) = converse(&Command::VaultUnlock, &[locked, refused]);
        assert!(result.unwrap_err().to_string().ends_with("the dialog was denied"));
        assert_eq!(notices, [UNLOCK_NOTICE]);

        // No account: the dialog would not open, so nothing announces one.
        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let no_account =
            Response::Error(ControlError::new(ErrorCode::VaultLoggedOut, "logged out"));
        let (result, _, notices) = converse(&Command::VaultUnlock, &[logged_out, no_account]);
        assert_eq!(result.unwrap_err().to_string(), "logged out");
        assert!(notices.is_empty(), "received: {notices:?}");
    }

    #[test]
    fn vault_login_asks_the_agent_only_when_a_login_is_due() {
        let login = |email: Option<&str>| Command::VaultLogin {
            email: email.map(str::to_owned),
            accept_kdf_change: false,
        };
        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, notices) =
            converse(&login(Some("ana@example.com")), &[logged_out, unlocked.clone()]);
        assert_eq!(
            result.unwrap(),
            "Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.\n"
        );
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"vault-status\"}\n{\"version\":1,\"request\":\"vault-login\",\"email\":\"ana@example.com\"}\n"
        );
        assert_eq!(notices, [LOGIN_NOTICE]);

        // A good session, named in other letters or not named at all: nothing to do.
        for email in [None, Some("ANA@example.com ")] {
            let (result, sent, notices) = converse(&login(email), std::slice::from_ref(&locked));
            assert!(result.unwrap().starts_with("Already logged in as ana@example.com."));
            assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");
            assert!(notices.is_empty(), "received: {notices:?}");
        }

        // The server wants a new login although the device holds the account.
        let stale = Response::Vault(VaultStatus {
            login_required: true,
            ..sample_vault(VaultState::Unlocked)
        });
        let (result, sent, notices) = converse(&login(None), &[stale, unlocked.clone()]);
        assert!(result.unwrap().starts_with("Logged in as ana@example.com"));
        assert!(
            sent.ends_with("{\"version\":1,\"request\":\"vault-login\"}\n"),
            "received: {sent}"
        );
        assert_eq!(notices, [LOGIN_NOTICE]);

        // Another account: the agent is asked, and says a logout comes first. No dialog
        // opens for that, so nothing announces one.
        let other = Response::Error(ControlError::new(ErrorCode::Failed, "log out first"));
        let (result, _, notices) = converse(&login(Some("bob@example.com")), &[unlocked, other]);
        assert_eq!(result.unwrap_err().to_string(), "log out first");
        assert!(notices.is_empty(), "received: {notices:?}");
    }

    #[test]
    fn a_login_refused_for_its_key_derivation_says_how_to_accept_it() {
        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let refused = Response::Error(ControlError::new(
            ErrorCode::KdfChanged,
            "(server KDF): expected PBKDF2 600000 or stronger | received: PBKDF2 5000",
        ));
        let login = Command::VaultLogin { email: None, accept_kdf_change: false };
        let (result, _, _) = converse(&login, &[logged_out, refused]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "(server KDF): expected PBKDF2 600000 or stronger | received: PBKDF2 5000\n\
             Nothing was sent to the server. If you changed these settings in the web vault \
             yourself, run `chaveiro vault login --accept-kdf-change`; if you did not, the \
             server may not be the one you think it is."
        );
    }

    #[test]
    fn vault_sync_says_what_is_at_hand_or_why_nothing_came() {
        let synced = [Response::Vault(sample_vault(VaultState::Unlocked))];
        let (result, sent, notices) = converse(&Command::VaultSync, &synced);
        assert_eq!(result.unwrap(), "Vault synced: 2 SSH keys at hand.\n");
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-sync\"}\n");
        assert!(notices.is_empty());

        let locked = [Response::Error(ControlError::new(
            ErrorCode::VaultLocked,
            "(vault https://vault.example.com): expected an unlocked vault to sync | received: \
             locked; `chaveiro vault unlock` first",
        ))];
        let (result, _, _) = converse(&Command::VaultSync, &locked);
        assert!(
            result.unwrap_err().to_string().ends_with("`chaveiro vault unlock` first"),
            "(locked vault): expected the daemon's words passed on"
        );
    }

    #[test]
    fn vault_logout_says_what_left_the_device() {
        let logged_out = [Response::Vault(sample_vault(VaultState::LoggedOut))];
        let (result, sent, notices) = converse(&Command::VaultLogout, &logged_out);
        assert_eq!(
            result.unwrap(),
            "Logged out: the account's offline copy and session are off this device.\n"
        );
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-logout\"}\n");
        assert!(notices.is_empty());
    }

    #[test]
    fn vault_status_and_lock_print_the_vault() {
        let locked = [Response::Vault(sample_vault(VaultState::Locked))];
        let (result, sent, _) = converse(&Command::VaultStatus { json: false }, &locked);
        assert!(result.unwrap().starts_with("vault https://vault.example.com\n"));
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");

        let (result, _, _) = converse(&Command::VaultStatus { json: true }, &locked);
        let parsed: VaultStatus = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(parsed, sample_vault(VaultState::Locked));

        let (result, sent, notices) = converse(&Command::VaultLock, &locked);
        assert_eq!(result.unwrap(), "The vault is locked.\n");
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-lock\"}\n");
        assert!(notices.is_empty());
    }

    impl Read for ScriptedDaemon {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.answers.read(buffer)
        }
    }

    impl Write for ScriptedDaemon {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.received.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn run(command: &Command, response: &Response) -> Result<String, Failure> {
        converse(command, std::slice::from_ref(response)).0
    }

    fn sample_key() -> SshKey {
        SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            public_key: "ssh-ed25519 AAAA work".into(),
            source: SshKeySource::File,
            state: SshKeyState::Locked,
            policy: SshKeyPolicy {
                gate: "confirm".into(),
                retain: "8h".into(),
                max_retain: "session".into(),
                relock_on: Vec::new(),
                origins: vec!["local".into()],
                gui_only: false,
                burst: true,
            },
        }
    }

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            version: "0.1.0".into(),
            pid: 7,
            started: "2026-12-07T09:12:00.000Z".into(),
            uptime_seconds: 60,
            config_file: "/c/config.toml".into(),
            agent_endpoint: "/run/agent.sock".into(),
            identity_agent: "/run/agent.sock".into(),
            wsl_endpoint: None,
            prompter: "/usr/bin/chaveiro-prompt".into(),
            prompter_available: true,
            keys: 1,
            unlocked_keys: 0,
            hardening: Vec::new(),
            vault: None,
            problems: Vec::new(),
        }
    }

    #[test]
    fn each_command_sends_its_request() {
        let cases = [
            (
                Command::Status { json: false },
                Response::Status(Box::new(sample_status())),
                "{\"version\":1,\"request\":\"status\"}\n",
            ),
            (
                Command::SshKeys { format: KeysFormat::Table },
                Response::SshKeys { keys: Vec::new() },
                "{\"version\":1,\"request\":\"ssh-keys\"}\n",
            ),
            (
                Command::SshLock { key: Some("work".into()) },
                Response::SshLocked { locked: 1 },
                "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n",
            ),
            (
                Command::Log { lines: 7, json: false },
                Response::AuditTail { records: Vec::new() },
                "{\"version\":1,\"request\":\"audit-tail\",\"limit\":7}\n",
            ),
            (
                Command::Reload,
                Response::Reloaded { keys: 0, problems: Vec::new() },
                "{\"version\":1,\"request\":\"reload\"}\n",
            ),
            (Command::Stop, Response::Stopping, "{\"version\":1,\"request\":\"stop\"}\n"),
        ];
        for (command, response, expected) in cases {
            let mut client = ScriptedDaemon::answering(&response);
            execute(&command, &mut client, Style::PLAIN, &mut |_| {}).unwrap();
            let sent = String::from_utf8(client.into_inner().received).unwrap();
            assert_eq!(sent, expected, "command {command:?}");
        }
    }

    #[test]
    fn answers_are_printed_in_the_format_asked_for() {
        let keys = Response::SshKeys { keys: vec![sample_key()] };
        let table = run(&Command::SshKeys { format: KeysFormat::Table }, &keys).unwrap();
        assert!(table.starts_with("NAME  TYPE"), "received: {table}");
        let public = run(&Command::SshKeys { format: KeysFormat::Public }, &keys).unwrap();
        assert_eq!(public, "ssh-ed25519 AAAA work\n");
        let json = run(&Command::SshKeys { format: KeysFormat::Json }, &keys).unwrap();
        let parsed: Vec<SshKey> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, [sample_key()]);

        let status = Response::Status(Box::new(sample_status()));
        let text = run(&Command::Status { json: false }, &status).unwrap();
        assert!(text.starts_with("chaveiro-agent 0.1.0 · pid 7 · up 1m\n"), "received: {text}");
        let json = run(&Command::Status { json: true }, &status).unwrap();
        assert_eq!(serde_json::from_str::<DaemonStatus>(&json).unwrap(), sample_status());

        assert_eq!(
            run(&Command::SshLock { key: None }, &Response::SshLocked { locked: 2 }).unwrap(),
            "Locked 2 keys.\n"
        );
        let problem = Problem { subject: "old".into(), message: "not found".into() };
        assert_eq!(
            run(&Command::Reload, &Response::Reloaded { keys: 1, problems: vec![problem] })
                .unwrap(),
            "Configuration reloaded: 1 key served.\n\nproblems\n  old  not found\n"
        );
        assert_eq!(
            run(&Command::Stop, &Response::Stopping).unwrap(),
            "The agent locked its keys and is stopping.\n"
        );
        assert_eq!(
            run(
                &Command::Log { lines: 5, json: true },
                &Response::AuditTail { records: Vec::new() }
            )
            .unwrap(),
            ""
        );
    }

    #[test]
    fn refusal_from_the_daemon_is_the_failure() {
        let refused = Response::Error(ControlError::new(
            ErrorCode::UnknownKey,
            "(key): expected one of: work | received: \"wrok\"",
        ));
        let failure = run(&Command::SshLock { key: Some("wrok".into()) }, &refused).unwrap_err();
        assert_eq!(failure.to_string(), "(key): expected one of: work | received: \"wrok\"");
    }

    #[test]
    fn answer_of_another_kind_is_named_with_the_request() {
        let failure = run(&Command::Reload, &Response::Stopping).unwrap_err();
        assert_eq!(
            failure.to_string(),
            "(control response): expected the answer to \"reload\" | received: an answer of another kind"
        );
    }

    #[test]
    fn local_commands_never_reach_the_daemon() {
        for command in [
            Command::Help,
            Command::Version,
            Command::SshSetup,
            Command::Autostart(AutostartAction::Enable),
        ] {
            let mut client = ScriptedDaemon::answering(&Response::Stopping);
            let failure = execute(&command, &mut client, Style::PLAIN, &mut |_| {}).unwrap_err();
            assert!(matches!(failure, Failure::NotForTheDaemon), "received: {failure}");
            assert!(client.into_inner().received.is_empty());
        }
    }
}
