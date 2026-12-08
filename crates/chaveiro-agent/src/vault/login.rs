// SPDX-License-Identifier: GPL-3.0-or-later

//! Logging in to the vault's account: the master password in one dialog, and the code of
//! the second step in another when the server asks for one.
//!
//! Neither travels over the control channel. The client names the account; everything
//! that proves who the user is goes from the dialog to the server.

use std::cell::Cell;

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditSink};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultStatus};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};
use zeroize::Zeroizing;

use super::commands::{audit_outcome_of, not_answered, open_vault, status_of, vault_event};
use super::{CodeRequest, LoginCode, LoginError, VaultState};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};

/// The account to log in to: the one the client named, else the one of the configuration,
/// else the one this device holds. A device that holds another account keeps it until a
/// logout: a login replaces the offline copy, and that should not happen by a typo.
fn account_to_log_in(
    state: &DaemonState,
    vault: &OpenVault,
    requested: Option<&str>,
) -> Result<String, ControlError> {
    let held = match vault.service.state() {
        VaultState::LoggedOut { .. } => None,
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => Some(email),
    };
    let requested = requested.map(str::trim).filter(|email| !email.is_empty());
    let wanted = requested.map(str::to_owned).or_else(|| state.vault_email()).or(held.clone());
    let Some(wanted) = wanted else {
        return Err(ControlError::new(
            ErrorCode::Malformed,
            "(vault login): expected the account's email, in the request or as `email` in \
             [vault] | received: neither",
        ));
    };
    match held {
        Some(held) if !held.eq_ignore_ascii_case(&wanted) => Err(ControlError::new(
            ErrorCode::Failed,
            format!(
                "(vault login): expected {held}, the account on this device | received: \
                 {wanted}; log out first to change accounts"
            ),
        )),
        _ => Ok(wanted),
    }
}

fn code_source(request: &CodeRequest) -> prompt::CodeSource {
    match request {
        CodeRequest::Authenticator => prompt::CodeSource::Authenticator,
        CodeRequest::Email { address } => prompt::CodeSource::Email { address: address.clone() },
        CodeRequest::NewDevice => prompt::CodeSource::NewDevice,
    }
}

/// The text a dialog answered with, without the blanks a code is often typed or pasted
/// with.
fn typed(response: &prompt::PromptResponse, compact: bool) -> Zeroizing<String> {
    let text = response.secret.as_ref().map_or("", prompt::Secret::expose);
    Zeroizing::new(if compact {
        text.chars().filter(|character| !character.is_whitespace()).collect()
    } else {
        text.to_owned()
    })
}

/// How one login ended, for the answer and the audit log.
struct Ended {
    outcome: QuestionOutcome,
    /// What the dialog that ended it was asking for.
    wanted: &'static str,
    /// How the user proved who they are, when they did.
    approval: &'static str,
    /// The server offered key derivation settings the login refused.
    kdf_changed: bool,
}

/// Runs the dialogs of one login against the server.
fn converse(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    email: &str,
    accept_kdf_change: bool,
) -> Ended {
    let ask = |ask: prompt::Ask,
               code_source: Option<prompt::CodeSource>,
               judge: &mut dyn FnMut(&prompt::PromptResponse) -> Judgement| {
        let question = Question {
            ask,
            subject: prompt::Subject::Vault {
                account: email.to_owned(),
                server: vault.server.clone(),
            },
            action: prompt::Action::Login,
            origin: prompt::Origin::Local,
            process: caller.requester.process.clone(),
            code_source,
        };
        state.agent.ask_question(question, caller.terminal, caller.hung_up, judge)
    };
    let kdf_changed = Cell::new(false);
    // What any step can end with, whatever it asked for.
    let stop = |error: LoginError| {
        kdf_changed.set(matches!(error, LoginError::KdfChanged(_)));
        Judgement::Stop(error.to_string())
    };

    // The password is needed again with the code, so it outlives its dialog.
    let mut password = Zeroizing::new(String::new());
    let mut second_step: Option<CodeRequest> = None;
    let outcome = ask(prompt::Ask::MasterPassword, None, &mut |response| {
        let attempt = typed(response, false);
        match vault.service.login(email, &attempt, None, accept_kdf_change) {
            Ok(()) => Judgement::Accept,
            Err(LoginError::CodeRequired(request)) => {
                password = attempt;
                second_step = Some(request);
                Judgement::Accept
            }
            Err(LoginError::WrongCredentials) => {
                Judgement::Wrong("Wrong email or master password. Try again.".to_owned())
            }
            Err(error) => stop(error),
        }
    });
    let Some(request) = second_step.filter(|_| outcome == QuestionOutcome::Accepted) else {
        return Ended {
            outcome,
            wanted: "the master password",
            approval: "master-password",
            kdf_changed: kdf_changed.get(),
        };
    };

    if matches!(request, CodeRequest::Email { .. })
        && let Err(error) = vault.service.send_login_email(email, &password, accept_kdf_change)
    {
        return Ended {
            outcome: QuestionOutcome::Stopped(error.to_string()),
            wanted: "the emailed code",
            approval: "master-password",
            kdf_changed: kdf_changed.get(),
        };
    }
    let outcome = ask(prompt::Ask::Code, Some(code_source(&request)), &mut |response| {
        let code = LoginCode { request: request.clone(), code: typed(response, true).to_string() };
        match vault.service.login(email, &password, Some(&code), accept_kdf_change) {
            Ok(()) => Judgement::Accept,
            Err(LoginError::WrongCode) => {
                Judgement::Wrong("That code was not accepted. Try again.".to_owned())
            }
            Err(LoginError::CodeRequired(_)) => Judgement::Stop(
                "(login): expected the server to accept the code | received: a request for \
                 another one"
                    .to_owned(),
            ),
            Err(error) => stop(error),
        }
    });
    Ended {
        outcome,
        wanted: "the code",
        approval: "master-password+code",
        kdf_changed: kdf_changed.get(),
    }
}

/// Answers `vault-login`: asks the user for the master password, and for the code when
/// the server wants one, and logs in with them.
pub(crate) fn login(
    state: &DaemonState,
    caller: &Caller<'_>,
    email: Option<&str>,
    accept_kdf_change: bool,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state)?;
    let email = account_to_log_in(state, vault, email)?;
    // A session the server still honours needs no new login; the dialogs would only
    // repeat what the device already has.
    if matches!(
        vault.service.state(),
        VaultState::Locked { login_required: false, .. }
            | VaultState::Unlocked { login_required: false, .. }
    ) {
        return Ok(status_of(state, vault));
    }

    let ended = converse(state, vault, caller, &email, accept_kdf_change);
    let accepted = ended.outcome == QuestionOutcome::Accepted;
    state.audit.record(AuditEvent {
        reason: ended.outcome.audit_reason().map(str::to_owned),
        approval: accepted.then(|| ended.approval.to_owned()),
        ..vault_event(AuditAction::Login, audit_outcome_of(&ended.outcome), &email, caller)
    });
    // A login that failed late may have replaced what the device holds all the same.
    state.rebuild_keys();
    if accepted {
        return Ok(status_of(state, vault));
    }
    let asker = state.agent.prompter_with(caller.terminal);
    let mut error = not_answered("vault login", ended.wanted, ended.outcome, asker);
    if ended.kdf_changed {
        error.code = ErrorCode::KdfChanged;
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(secret: Option<&str>) -> prompt::PromptResponse {
        prompt::PromptResponse {
            id: "1".into(),
            decision: prompt::Decision::Approve,
            secret: secret.map(|secret| prompt::Secret::new(secret.to_owned())),
            retention: None,
            burst: false,
        }
    }

    #[test]
    fn a_code_loses_its_blanks_and_a_password_keeps_them() {
        assert_eq!(typed(&response(Some(" 246 813\t")), true).as_str(), "246813");
        assert_eq!(typed(&response(Some(" open sesame ")), false).as_str(), " open sesame ");
        assert_eq!(typed(&response(None), true).as_str(), "");
    }

    #[test]
    fn a_code_request_tells_the_dialog_where_the_code_is() {
        assert_eq!(code_source(&CodeRequest::Authenticator), prompt::CodeSource::Authenticator);
        assert_eq!(code_source(&CodeRequest::NewDevice), prompt::CodeSource::NewDevice);
        let address = Some("a***@example.com".to_owned());
        assert_eq!(
            code_source(&CodeRequest::Email { address: address.clone() }),
            prompt::CodeSource::Email { address }
        );
    }
}
