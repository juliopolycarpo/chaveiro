// SPDX-License-Identifier: GPL-3.0-or-later

//! What the control channel asks of the vault: its status, an unlock, a lock, a logout.
//! A login is in [`super::login`].
//!
//! The master password is asked for in the daemon's own dialog and never travels over the
//! control channel: a client can start an unlock, only the user can finish it.

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditProcess, AuditSink};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultStatus};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};

use super::{VaultError, VaultState};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};

/// The vault of a daemon that has one.
pub(super) fn open_vault(state: &DaemonState) -> Result<&OpenVault, ControlError> {
    state.vault.as_ref().ok_or_else(|| {
        ControlError::new(
            ErrorCode::NoVault,
            "(vault): expected a [vault] section the agent could open at start | received: \
             none; see `chaveiro status` for a vault that did not open",
        )
    })
}

/// The vault as the control channel shows it.
pub(crate) fn status_of(state: &DaemonState, vault: &OpenVault) -> VaultStatus {
    let ssh_keys =
        state.agent.statuses().iter().filter(|key| key.kind == prompt::KeySource::Vault).count();
    let (state, account, login_required, reason) = match vault.service.state() {
        VaultState::LoggedOut { reason } => {
            (chaveiro_proto::VaultState::LoggedOut, None, false, reason)
        }
        VaultState::Locked { email, login_required } => {
            (chaveiro_proto::VaultState::Locked, Some(email), login_required, None)
        }
        VaultState::Unlocked { email, login_required } => {
            (chaveiro_proto::VaultState::Unlocked, Some(email), login_required, None)
        }
    };
    VaultStatus {
        server: vault.server.clone(),
        state,
        account,
        login_required,
        reason,
        ssh_keys: u32::try_from(ssh_keys).unwrap_or(u32::MAX),
    }
}

/// Answers `vault-status`.
pub(crate) fn status(state: &DaemonState) -> Result<VaultStatus, ControlError> {
    open_vault(state).map(|vault| status_of(state, vault))
}

/// A record about the vault as a whole, on behalf of `caller`.
pub(super) fn vault_event(
    action: AuditAction,
    outcome: AuditOutcome,
    account: &str,
    caller: &Caller<'_>,
) -> AuditEvent {
    AuditEvent {
        subject: Some(account.to_owned()),
        origin: Some("local".to_owned()),
        process: caller.requester.process.as_ref().map(|process| AuditProcess {
            pid: process.pid,
            name: process.name.clone(),
            executable: process.executable.clone(),
            ancestors: process.ancestors.clone(),
        }),
        ..AuditEvent::new(action, outcome)
    }
}

/// How the audit log classes a question that was not accepted.
pub(super) const fn audit_outcome_of(outcome: &QuestionOutcome) -> AuditOutcome {
    match outcome {
        QuestionOutcome::Accepted => AuditOutcome::Allowed,
        QuestionOutcome::NoPrompter => AuditOutcome::Refused,
        QuestionOutcome::Stopped(_) | QuestionOutcome::Failed(_) => AuditOutcome::Failed,
        QuestionOutcome::Denied
        | QuestionOutcome::TooManyAttempts
        | QuestionOutcome::TimedOut
        | QuestionOutcome::Cancelled => AuditOutcome::Denied,
    }
}

/// Why `operation` did not happen, when the dialog that asked for `wanted` ended with
/// anything but an accepted answer.
pub(super) fn not_answered(
    operation: &str,
    wanted: &str,
    outcome: QuestionOutcome,
) -> ControlError {
    let (code, received) = match outcome {
        QuestionOutcome::Accepted | QuestionOutcome::Cancelled => {
            (ErrorCode::NotApproved, "the request was withdrawn".to_owned())
        }
        QuestionOutcome::Denied => (ErrorCode::NotApproved, "the dialog was denied".to_owned()),
        QuestionOutcome::TooManyAttempts => {
            (ErrorCode::NotApproved, "a wrong one too many times".to_owned())
        }
        QuestionOutcome::TimedOut => (ErrorCode::NotApproved, "no answer in time".to_owned()),
        QuestionOutcome::NoPrompter => (
            ErrorCode::NotApproved,
            "no way to ask: the prompter is missing or the agent has no session to show it in"
                .to_owned(),
        ),
        QuestionOutcome::Stopped(reason) | QuestionOutcome::Failed(reason) => {
            (ErrorCode::Failed, reason)
        }
    };
    ControlError::new(
        code,
        format!("({operation}): expected {wanted} in the dialog | received: {received}"),
    )
}

/// Answers `vault-unlock`: asks the user for the master password and unlocks with it.
pub(crate) fn unlock(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state)?;
    let account = match vault.service.state() {
        VaultState::Unlocked { .. } => return Ok(status_of(state, vault)),
        VaultState::LoggedOut { .. } => {
            return Err(ControlError::new(
                ErrorCode::VaultLoggedOut,
                format!(
                    "(vault {}): expected a logged-in account to unlock | received: logged out",
                    vault.server
                ),
            ));
        }
        VaultState::Locked { email, .. } => email,
    };

    let question = Question {
        ask: prompt::Ask::MasterPassword,
        subject: prompt::Subject::Vault { account: account.clone(), server: vault.server.clone() },
        action: prompt::Action::Unlock,
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        code_source: None,
    };
    // The dialog of a signature may unlock the vault while this request waits behind it:
    // then there is nothing left to ask.
    let no_longer_needed = || (caller.hung_up)() || vault.service.state().is_unlocked();
    let outcome = state.agent.ask_question(question, &no_longer_needed, &mut |response| {
        let password = response.secret.as_ref().map_or("", prompt::Secret::expose);
        match vault.service.prove_password(password) {
            Ok(()) => Judgement::Accept,
            Err(VaultError::WrongPassword) => {
                Judgement::Wrong("Wrong master password. Try again.".to_owned())
            }
            Err(VaultError::Unavailable(reason)) => Judgement::Stop(reason),
        }
    });

    if outcome == QuestionOutcome::Accepted {
        state.audit.record(AuditEvent {
            approval: Some("master-password".to_owned()),
            ..vault_event(AuditAction::Unlock, AuditOutcome::Allowed, &account, caller)
        });
    } else if vault.service.state().is_unlocked() {
        // Unlocked by the dialog in front of this one, which has its own record.
    } else {
        state.audit.record(AuditEvent {
            reason: outcome.audit_reason().map(str::to_owned),
            ..vault_event(AuditAction::Unlock, audit_outcome_of(&outcome), &account, caller)
        });
        return Err(not_answered("vault unlock", "the master password", outcome));
    }
    // The answer shows the keys under the policies the unlock revealed.
    state.rebuild_keys();
    Ok(status_of(state, vault))
}

/// Answers `vault-lock`.
pub(crate) fn lock(state: &DaemonState, caller: &Caller<'_>) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state)?;
    lock_on_request(state, vault, caller);
    Ok(status_of(state, vault))
}

/// Answers `vault-logout`: the account leaves this device.
pub(crate) fn logout(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state)?;
    let account = match vault.service.state() {
        VaultState::LoggedOut { .. } => return Ok(status_of(state, vault)),
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => email,
    };
    let removed = vault.service.logout();
    let outcome = if removed.is_ok() { AuditOutcome::Allowed } else { AuditOutcome::Failed };
    state.audit.record(AuditEvent {
        reason: Some(if removed.is_ok() { "user" } else { "unavailable" }.to_owned()),
        ..vault_event(AuditAction::Logout, outcome, &account, caller)
    });
    // The vault's keys are gone from the list, whatever could not be removed from disk.
    state.rebuild_keys();
    removed.map_err(|error| {
        ControlError::new(
            ErrorCode::Failed,
            format!(
                "(vault logout): expected the offline copy and the session removed | received: {error}"
            ),
        )
    })?;
    Ok(status_of(state, vault))
}

/// Locks `vault` because the user asked. Returns whether it was unlocked.
pub(crate) fn lock_on_request(state: &DaemonState, vault: &OpenVault, caller: &Caller<'_>) -> bool {
    let VaultState::Unlocked { email, .. } = vault.service.state() else { return false };
    if !vault.service.lock() {
        return false;
    }
    state.audit.record(AuditEvent {
        reason: Some("user".to_owned()),
        ..vault_event(AuditAction::Lock, AuditOutcome::Allowed, &email, caller)
    });
    state.rebuild_keys();
    true
}
