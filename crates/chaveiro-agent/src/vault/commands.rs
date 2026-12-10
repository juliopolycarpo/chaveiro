// SPDX-License-Identifier: GPL-3.0-or-later

//! What the control channel asks of the vault: its status, an unlock, a lock, a sync, a
//! logout. A login is in [`super::login`].
//!
//! The master password is asked for in the daemon's own dialog and never travels over the
//! control channel: a client can start an unlock, only the user can finish it.

use std::time::{SystemTime, UNIX_EPOCH};

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditProcess, AuditSink};
use chaveiro_core::engine::Prompter;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultLoginMethod, VaultStatus};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};

use super::{
    LoginMethod, ProviderContext, QuickUnlockFailure, QuickUnlockKeyProvider, QuickUnlockLimits,
    QuickUnlockOutcome, SyncError, VaultError, VaultState,
};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};
use crate::diagnostics;

/// The vault of a daemon that has one.
pub(super) fn open_vault(state: &DaemonState) -> Result<&OpenVault, ControlError> {
    state.vault.as_ref().ok_or_else(|| {
        // The file this agent reads, which `--config` may have moved from the default.
        ControlError::new(
            ErrorCode::NoVault,
            format!(
                "(vault): expected a [vault] section the agent could open at start | received: \
                 none; add `server = \"<url>\"` under [vault] in {} and restart the agent \
                 (`chaveiro stop`, then `chaveiro-agent`), or see `chaveiro status` for a \
                 vault that did not open",
                state.options.config_file.display()
            ),
        )
    })
}

/// The vault as the control channel shows it.
pub(crate) fn status_of(daemon: &DaemonState, vault: &OpenVault) -> VaultStatus {
    let ssh_keys =
        daemon.agent.statuses().iter().filter(|key| key.kind == prompt::KeySource::Vault).count();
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
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    VaultStatus {
        server: vault.server.clone(),
        state,
        account,
        login_required,
        reason,
        ssh_keys: u32::try_from(ssh_keys).unwrap_or(u32::MAX),
        synced_seconds_ago: vault.service.last_sync().map(|synced| now.saturating_sub(synced)),
        sync_problem: vault.service.sync_problem(),
        configured_email: daemon.vault_email(),
        cli_gate: Some(daemon.vault_cli_gate().to_string()),
        clipboard_clear_seconds: Some(daemon.vault_clipboard_clear().as_secs()),
        login_method: vault.service.login_method().map(|method| match method {
            LoginMethod::Password => VaultLoginMethod::Password,
            LoginMethod::ApiKey => VaultLoginMethod::ApiKey,
        }),
        warnings: vault.service.warnings(),
    }
}

/// Answers `vault-status`.
pub(crate) fn status(state: &DaemonState) -> Result<VaultStatus, ControlError> {
    open_vault(state).map(|vault| status_of(state, vault))
}

/// A record about the vault as a whole, on behalf of `caller`.
pub(crate) fn vault_event(
    action: AuditAction,
    outcome: AuditOutcome,
    account: &str,
    caller: &Caller<'_>,
) -> AuditEvent {
    caller_event(
        AuditEvent { subject: Some(account.to_owned()), ..AuditEvent::new(action, outcome) },
        caller,
    )
}

/// `record` with where a control request came from: the local machine, since the control
/// channel takes no forwarded clients, and the program that sent it.
pub(crate) fn caller_event(record: AuditEvent, caller: &Caller<'_>) -> AuditEvent {
    AuditEvent {
        origin: Some("local".to_owned()),
        process: caller.requester.process.as_ref().map(|process| AuditProcess {
            pid: process.pid,
            name: process.name.clone(),
            executable: process.executable.clone(),
            ancestors: process.ancestors.clone(),
        }),
        ..record
    }
}

/// How the audit log classes a question that was not accepted.
pub(crate) const fn audit_outcome_of(outcome: &QuestionOutcome) -> AuditOutcome {
    match outcome {
        QuestionOutcome::Accepted => AuditOutcome::Allowed,
        QuestionOutcome::NoPrompter | QuestionOutcome::RecentlyDenied(_) => AuditOutcome::Refused,
        QuestionOutcome::Stopped(_) | QuestionOutcome::Failed(_) => AuditOutcome::Failed,
        QuestionOutcome::Denied
        | QuestionOutcome::TooManyAttempts
        | QuestionOutcome::TimedOut
        | QuestionOutcome::Cancelled => AuditOutcome::Denied,
    }
}

/// Why `operation` did not happen, when the question for `wanted` that `asker` asked
/// ended with anything but an accepted answer. The error carries the audit log's reason.
pub(crate) fn not_answered(
    operation: &str,
    wanted: &str,
    outcome: QuestionOutcome,
    asker: Prompter,
) -> ControlError {
    let reason = outcome.audit_reason();
    let (place, refused) = match asker {
        Prompter::Terminal => ("in the terminal", "it was refused"),
        Prompter::Graphical | Prompter::Unavailable => ("in the dialog", "the dialog was denied"),
    };
    let (code, received) = match outcome {
        QuestionOutcome::Accepted | QuestionOutcome::Cancelled => {
            (ErrorCode::NotApproved, "the request was withdrawn".to_owned())
        }
        QuestionOutcome::Denied => (ErrorCode::NotApproved, refused.to_owned()),
        QuestionOutcome::RecentlyDenied(_) => (
            ErrorCode::NotApproved,
            "no dialog: the same request was refused a moment ago; wait a few seconds before \
             asking again"
                .to_owned(),
        ),
        QuestionOutcome::TooManyAttempts => {
            (ErrorCode::NotApproved, "a wrong one too many times".to_owned())
        }
        QuestionOutcome::TimedOut => (ErrorCode::NotApproved, "no answer in time".to_owned()),
        QuestionOutcome::NoPrompter => (
            ErrorCode::NotApproved,
            "no way to ask: no dialog can open, as the prompter is missing or there is no \
             graphical session, and the client offered no terminal"
                .to_owned(),
        ),
        QuestionOutcome::Stopped(reason) | QuestionOutcome::Failed(reason) => {
            (ErrorCode::Failed, reason)
        }
    };
    let error = ControlError::new(
        code,
        format!("({operation}): expected {wanted} {place} | received: {received}"),
    );
    match reason {
        Some(reason) => error.with_reason(reason),
        None => error,
    }
}

/// What the master password typed in a dialog of `vault` comes to: it unlocks a locked
/// vault and is checked against an unlocked one.
pub(crate) fn judge_master_password(
    vault: &OpenVault,
    response: &prompt::PromptResponse,
) -> Judgement {
    let password = response.secret.as_ref().map_or("", prompt::Secret::expose);
    match vault.service.prove_password(password) {
        Ok(()) => Judgement::Accept,
        Err(VaultError::WrongPassword) => {
            Judgement::Wrong("Wrong master password. Try again.".to_owned())
        }
        Err(VaultError::Unavailable(reason)) => Judgement::Stop(reason),
    }
}

/// The answer to a request that needs an account on this device, when there is none.
pub(super) fn logged_out(vault: &OpenVault, wanted: &str) -> ControlError {
    ControlError::new(
        ErrorCode::VaultLoggedOut,
        format!(
            "(vault {}): expected a logged-in account to {wanted} | received: logged out",
            vault.server
        ),
    )
}

/// Answers `vault-sync`: brings the vault from the server and serves what it holds now.
pub(crate) fn sync(state: &DaemonState) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state)?;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "sync")),
        VaultState::Locked { .. } => {
            // A sync is checked against the keys of the vault, which a locked one lacks.
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to sync | received: locked; \
                     `chaveiro vault unlock` first",
                    vault.server
                ),
            ));
        }
        VaultState::Unlocked { .. } => {}
    }
    vault.service.sync().map_err(|error| {
        let message = match error {
            SyncError::LoginRequired(reason) => format!(
                "(vault sync): expected a session the server accepts | received: {reason}; \
                 `chaveiro vault login` starts a new one"
            ),
            other => format!(
                "(vault sync): expected the vault from {} | received: {other}",
                vault.server
            ),
        };
        ControlError::new(ErrorCode::Failed, message)
    })?;
    // The answer shows the keys the sync brought.
    state.rebuild_keys();
    Ok(status_of(state, vault))
}

/// The sync nobody asked for: after an unlock, and at the configured interval. It takes
/// an unlocked vault whose session the server still accepts, and reports to the daemon's
/// log; `vault-status` shows a failure until a sync works.
pub(crate) fn sync_unattended(vault: &OpenVault) {
    if !matches!(vault.service.state(), VaultState::Unlocked { login_required: false, .. }) {
        return;
    }
    match vault.service.sync() {
        Ok(()) => diagnostics::info(format_args!("vault {}: synced", vault.server)),
        // The vault was locked or replaced meanwhile: there is nothing to report.
        Err(SyncError::Superseded(_)) => {}
        Err(error) => {
            diagnostics::warning(format_args!("vault {}: sync failed: {error}", vault.server));
        }
    }
}

/// Answers `vault-unlock`: asks the user for the master password and unlocks with it.
pub(crate) fn unlock(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state)?;
    let account = match vault.service.state() {
        VaultState::Unlocked { .. } => return Ok(status_of(state, vault)),
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "unlock")),
        VaultState::Locked { email, .. } => email,
    };

    let question = Question {
        ask: prompt::Ask::MasterPassword,
        subject: prompt::Subject::Vault { account: account.clone(), server: vault.server.clone() },
        action: prompt::Action::Unlock,
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        asker: caller.asker(),
        code_source: None,
        quick_unlock: None,
    };
    // The dialog of a signature may unlock the vault while this request waits behind it:
    // then there is nothing left to ask.
    let no_longer_needed = || (caller.hung_up)() || vault.service.state().is_unlocked();
    let outcome =
        state.agent.ask_question(question, caller.terminal, &no_longer_needed, &mut |response| {
            judge_master_password(vault, response)
        });

    if outcome == QuestionOutcome::Accepted {
        state.audit.record(AuditEvent {
            approval: Some("master-password".to_owned()),
            ..vault_event(AuditAction::Unlock, AuditOutcome::Allowed, &account, caller)
        });
    } else if vault.service.state().is_unlocked() {
        // Unlocked by the dialog in front of this one, which has its own record.
    } else {
        if outcome.is_worth_recording() {
            state.audit.record(AuditEvent {
                reason: outcome.audit_reason().map(str::to_owned),
                ..vault_event(AuditAction::Unlock, audit_outcome_of(&outcome), &account, caller)
            });
        }
        let asker = state.agent.prompter_with(caller.terminal);
        return Err(not_answered("vault unlock", "the master password", outcome, asker));
    }
    // The answer shows the keys under the policies the unlock revealed.
    state.rebuild_keys();
    Ok(status_of(state, vault))
}

/// Unlocks the vault with quick unlock instead of the master password dialog, and
/// records it: `approval` is `quick-unlock`, the user's proof being the system prompt
/// `provider` showed.
///
/// A vault that is unlocked already is left alone and records nothing. A cancelled
/// prompt is recorded as denied, a failure as failed, with the reason, and a vault with
/// no envelope records nothing, as no prompt was shown. The caller rebuilds the key list
/// after a success, as [`unlock`] does, since the policies are known only now.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the control channel reaches it in the next step")
)]
pub(crate) fn quick_unlock(
    vault: &OpenVault,
    audit: &dyn AuditSink,
    caller: &Caller<'_>,
    provider: &dyn QuickUnlockKeyProvider,
    limits: &QuickUnlockLimits,
    context: &ProviderContext,
) -> Result<(), QuickUnlockFailure> {
    let account = match vault.service.state() {
        VaultState::Unlocked { .. } => return Ok(()),
        VaultState::LoggedOut { .. } => {
            return Err(QuickUnlockFailure::Unavailable(format!(
                "(vault {}): expected a locked vault to quick unlock | received: logged out",
                vault.server
            )));
        }
        VaultState::Locked { email, .. } => email,
    };
    let result = vault.service.quick_unlock(provider, limits, context);
    let (outcome, reason, approval) = match &result {
        Ok(QuickUnlockOutcome::Unlocked) => (AuditOutcome::Allowed, None, Some("quick-unlock")),
        // Another unlock got there first: it recorded itself, and this one did nothing.
        Ok(QuickUnlockOutcome::AlreadyUnlocked) => return Ok(()),
        Err(QuickUnlockFailure::Cancelled) => (AuditOutcome::Denied, Some("cancelled"), None),
        Err(QuickUnlockFailure::Invalidated(_)) => {
            (AuditOutcome::Failed, Some("invalidated"), None)
        }
        Err(QuickUnlockFailure::Unavailable(_) | QuickUnlockFailure::WrongPassword) => {
            (AuditOutcome::Failed, Some("unavailable"), None)
        }
        // A lock, logout or disable came while the prompt was open: the user said yes to
        // something that no longer applies, and the vault stayed as they left it.
        Err(QuickUnlockFailure::Superseded(_)) => (AuditOutcome::Failed, Some("superseded"), None),
        // No prompt was shown and nothing was asked of the user.
        Err(QuickUnlockFailure::NotEnrolled) => return result.map(|_| ()),
    };
    audit.record(AuditEvent {
        reason: reason.map(str::to_owned),
        approval: approval.map(str::to_owned),
        ..vault_event(AuditAction::Unlock, outcome, &account, caller)
    });
    result.map(|_| ())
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
    // Asked whatever the state: a login on the network counts the request and locks what
    // it comes back with.
    if !vault.service.lock(LOCKED_BY_USER) {
        return false;
    }
    let email = locked_account(vault);
    state.audit.record(AuditEvent {
        reason: Some(LOCKED_BY_USER.to_owned()),
        ..vault_event(AuditAction::Lock, AuditOutcome::Allowed, &email, caller)
    });
    state.rebuild_keys();
    true
}

/// Locks `vault` without anybody asking: it went unused for too long, or the session
/// changed. `reason` goes to the audit log. Returns whether the vault was unlocked. The
/// key list follows as after any change of the vault.
pub(crate) fn lock_unattended(state: &DaemonState, vault: &OpenVault, reason: &str) -> bool {
    // Asked whatever the state, as `lock_on_request` is.
    if !vault.service.lock(reason) {
        return false;
    }
    record_unattended_lock(state, vault, reason);
    true
}

/// The audit word for a lock the user asked for.
const LOCKED_BY_USER: &str = "user";

/// Records a lock that the latest login applied when it came back, because one was asked
/// for while it was on the network. The record names the cause of that request, as the
/// lock would have had the vault been unlocked then. Records nothing when the login
/// applied no lock.
pub(crate) fn record_lock_applied_by_login(state: &DaemonState, vault: &OpenVault) {
    if let Some(reason) = vault.service.take_lock_applied_by_login() {
        record_unattended_lock(state, vault, &reason);
    }
}

fn record_unattended_lock(state: &DaemonState, vault: &OpenVault, reason: &str) {
    state.audit.record(AuditEvent {
        subject: Some(locked_account(vault)),
        reason: Some(reason.to_owned()),
        ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
    });
    diagnostics::info(format_args!("vault {}: locked ({reason})", vault.server));
}

/// The email of the account `vault` holds, for the audit record of a lock that just
/// happened; empty if a logout came in between.
fn locked_account(vault: &OpenVault) -> String {
    match vault.service.state() {
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => email,
        VaultState::LoggedOut { .. } => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD, service};
    use chaveiro_ssh::agent::Requester;
    use chaveiro_vault::account::{FakeQuickUnlockProvider, ProviderError};
    use std::sync::Mutex;

    /// An audit sink that keeps what it is given.
    #[derive(Default)]
    struct CollectedAudit(Mutex<Vec<AuditEvent>>);

    impl AuditSink for CollectedAudit {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    impl CollectedAudit {
        fn events(&self) -> Vec<AuditEvent> {
            self.0.lock().unwrap().clone()
        }
    }

    /// A vault of the fake account, locked, with quick unlock turned on or not.
    fn quick_vault(
        account: FakeVaultAccount,
        provider: &FakeQuickUnlockProvider,
        enrolled: bool,
    ) -> OpenVault {
        let (service, _changes) = service(account);
        if enrolled {
            service
                .enable_quick_unlock(MASTER_PASSWORD, provider, &ProviderContext::default())
                .unwrap();
        }
        OpenVault { server: "https://vault.example.com".into(), service }
    }

    fn quick_unlock_as_caller(
        vault: &OpenVault,
        audit: &CollectedAudit,
        provider: &FakeQuickUnlockProvider,
    ) -> Result<(), QuickUnlockFailure> {
        let requester = Requester::default();
        let caller =
            Caller { requester: &requester, hung_up: &|| false, terminal: None, window: false };
        quick_unlock(
            vault,
            audit,
            &caller,
            provider,
            &QuickUnlockLimits::default(),
            &ProviderContext::default(),
        )
    }

    #[test]
    fn a_quick_unlock_is_audited_as_an_unlock_approved_by_the_system_prompt() {
        let provider = FakeQuickUnlockProvider::new();
        let vault = quick_vault(FakeVaultAccount::locked(), &provider, true);
        let audit = CollectedAudit::default();
        quick_unlock_as_caller(&vault, &audit, &provider).unwrap();
        assert!(vault.service.state().is_unlocked());
        let events = audit.events();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].action, AuditAction::Unlock);
        assert_eq!(events[0].outcome, AuditOutcome::Allowed);
        assert_eq!(events[0].approval.as_deref(), Some("quick-unlock"));
        assert_eq!(events[0].subject.as_deref(), Some("ana@example.com"));
        assert_eq!(events[0].origin.as_deref(), Some("local"));
    }

    #[test]
    fn a_cancelled_or_failed_quick_unlock_is_audited_and_leaves_the_vault_locked() {
        let provider = FakeQuickUnlockProvider::new();
        let vault = quick_vault(FakeVaultAccount::locked(), &provider, true);
        let audit = CollectedAudit::default();

        provider.fail_next_derive(ProviderError::Cancelled);
        assert_eq!(
            quick_unlock_as_caller(&vault, &audit, &provider),
            Err(QuickUnlockFailure::Cancelled)
        );
        provider.fail_next_derive(ProviderError::Failed { reason: "the TPM timed out".into() });
        assert!(matches!(
            quick_unlock_as_caller(&vault, &audit, &provider),
            Err(QuickUnlockFailure::Unavailable(_))
        ));
        provider.lose_credential();
        assert!(matches!(
            quick_unlock_as_caller(&vault, &audit, &provider),
            Err(QuickUnlockFailure::Invalidated(_))
        ));
        assert!(!vault.service.state().is_unlocked());

        let seen: Vec<_> = audit
            .events()
            .into_iter()
            .map(|event| (event.outcome, event.reason, event.approval))
            .collect();
        assert_eq!(
            seen,
            [
                (AuditOutcome::Denied, Some("cancelled".to_owned()), None),
                (AuditOutcome::Failed, Some("unavailable".to_owned()), None),
                (AuditOutcome::Failed, Some("invalidated".to_owned()), None),
            ]
        );
    }

    #[test]
    fn a_quick_unlock_with_nothing_to_do_or_nothing_asked_is_not_audited() {
        let provider = FakeQuickUnlockProvider::new();
        let audit = CollectedAudit::default();

        // No envelope: no prompt was shown.
        let vault = quick_vault(FakeVaultAccount::locked(), &provider, false);
        assert_eq!(
            quick_unlock_as_caller(&vault, &audit, &provider),
            Err(QuickUnlockFailure::NotEnrolled)
        );

        // Unlocked already.
        vault.service.prove_password(MASTER_PASSWORD).unwrap();
        quick_unlock_as_caller(&vault, &audit, &provider).unwrap();

        // Logged out.
        let vault = quick_vault(FakeVaultAccount::logged_out(), &provider, false);
        let refused = quick_unlock_as_caller(&vault, &audit, &provider);
        assert!(
            matches!(&refused, Err(QuickUnlockFailure::Unavailable(reason)) if reason.contains("received: logged out")),
            "(logged out): expected a refusal naming the state | received: {refused:?}"
        );
        assert_eq!(provider.derives(), 0, "(nothing to do): expected no prompt");
        assert!(audit.events().is_empty(), "{:?}", audit.events());
    }

    #[test]
    fn the_unattended_sync_leaves_a_vault_it_cannot_sync_alone() {
        let account = FakeVaultAccount::locked();
        let server = account.server();
        let (service, _changes) = service(account);
        let vault = OpenVault { server: "https://vault.example.com".into(), service };

        sync_unattended(&vault);
        assert_eq!(server.syncs_started(), 0, "(locked vault): expected no sync started");

        vault.service.prove_password(MASTER_PASSWORD).unwrap();
        sync_unattended(&vault);
        assert_eq!(server.fetches(), 1);

        // The server ended the session: asking again every interval would get the same
        // answer, so it waits for the login.
        server.fail_syncs_with(Some(SyncError::LoginRequired("the session ended".into())));
        sync_unattended(&vault);
        assert_eq!(server.syncs_started(), 2);
        sync_unattended(&vault);
        assert_eq!(server.syncs_started(), 2, "(login due): expected no sync started");
        assert_eq!(vault.service.sync_problem().as_deref(), Some("the session ended"));
    }
}
