// SPDX-License-Identifier: GPL-3.0-or-later

//! Writes to the vault over the control channel: create a login, edit one, move one to the
//! trash, and generate a password.
//!
//! A write is asked about at least as strictly as a reveal. The dialog asks whatever
//! `[vault].cli_gate` says, and one click when it says `none`: a value released to a
//! script that asked once costs nothing more, while a write nobody saw could replace a
//! password the user relies on. A terminal asks for the master password, as it does for a
//! reveal. The daemon's own window gets no exemption: it does not write yet, and a click
//! there is no approval of this item.
//!
//! What can be refused without the user is refused before the dialog: a vault that is not
//! unlocked, an item that is unknown, ambiguous or not a login, an item the account would
//! not write (an organization's, a sealed blob, an account at security version 2 or
//! more), a login whose content does not read back as stored, an edit that changes
//! nothing or sets a checkbox to something other than true or false. The dialog shows
//! the values a save writes, except secrets, which it names. Every write that gets past those checks is one audit record, allowed, denied
//! or failed, naming the item and what the write touched. Never a value.

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::Gate;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, PasswordRules, SecretText, VaultCustomField, VaultLogin,
    VaultLoginChanges, VaultWritten,
};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};
use chaveiro_vault::account::system_rng;
use chaveiro_vault::generator::{self, generate_password};
use chaveiro_vault::model::{CustomField, CustomValue, FieldKind, ItemType, LoginItem, LoginUri};
use zeroize::Zeroizing;

use super::commands::{
    audit_outcome_of, judge_master_password, logged_out, not_answered, open_vault, vault_event,
};
use super::items::{Refusal, find_item, shown_name};
use super::{PlannedWrite, VaultItem, VaultState, WriteError};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};

/// One write a client asked for.
enum Wanted<'a> {
    Create(&'a VaultLogin),
    Edit { item: &'a str, changes: &'a VaultLoginChanges },
    Trash { item: &'a str },
}

impl Wanted<'_> {
    /// The command line's name for it, which error messages start with.
    const fn operation(&self) -> &'static str {
        match self {
            Self::Create(_) => "vault add",
            Self::Edit { .. } => "vault edit",
            Self::Trash { .. } => "vault rm",
        }
    }

    /// What the audit log records as its purpose: `create`, `edit <fields>`, `trash`.
    fn purpose(&self) -> String {
        match self {
            Self::Create(_) => "create".to_owned(),
            Self::Edit { changes, .. } => format!("edit {}", changes.touched().join(", ")),
            Self::Trash { .. } => "trash".to_owned(),
        }
    }

    /// What the dialog asks to do. `found` is the item an edit changes, as listed.
    fn action(&self, found: Option<&VaultItem>) -> prompt::Action {
        match self {
            Self::Create(login) => {
                prompt::Action::SaveLogin { new: true, changes: new_login_changes(login) }
            }
            Self::Edit { changes, .. } => {
                prompt::Action::SaveLogin { new: false, changes: edit_changes(changes, found) }
            }
            Self::Trash { .. } => prompt::Action::TrashItem,
        }
    }
}

/// What the dialog shows of a new login: its user name and URIs, and its secrets and
/// custom fields by name.
fn new_login_changes(login: &VaultLogin) -> Vec<prompt::LoginChange> {
    let mut shown = Vec::new();
    if let Some(username) = login.username.as_deref().and_then(text) {
        shown.push(prompt::LoginChange::Username { username: Some(username) });
    }
    for uri in login.uris.iter().filter(|uri| !uri.is_empty()) {
        shown.push(prompt::LoginChange::UriAdded { uri: uri.clone() });
    }
    let set =
        |value: &Option<SecretText>| value.as_ref().is_some_and(|value| !value.expose().is_empty());
    for (what, present) in [
        ("password", set(&login.password)),
        ("TOTP", set(&login.totp)),
        ("notes", set(&login.notes)),
    ] {
        if present {
            shown.push(named(what));
        }
    }
    for field in &login.fields {
        let kind = if field.hidden == Some(true) { "hidden field" } else { "field" };
        shown.push(named(&format!("{kind} {}", field.name)));
    }
    if login.favorite {
        shown.push(named("favorite"));
    }
    shown
}

/// What the dialog shows of an edit of `found`: the new name, the new user name, each URI
/// added or removed, and the rest by name.
fn edit_changes(
    changes: &VaultLoginChanges,
    found: Option<&VaultItem>,
) -> Vec<prompt::LoginChange> {
    let mut shown = Vec::new();
    if let Some(name) = &changes.name {
        shown.push(prompt::LoginChange::Rename { name: name.clone() });
    }
    if let Some(username) = &changes.username {
        shown.push(prompt::LoginChange::Username { username: text(username) });
    }
    if let Some(uris) = &changes.uris {
        let old = found.map_or(&[][..], |item| item.uris.as_slice());
        let new: Vec<&String> = uris.iter().filter(|uri| !uri.is_empty()).collect();
        let removed: Vec<&String> = old.iter().filter(|uri| !new.contains(uri)).collect();
        let added: Vec<&&String> = new.iter().filter(|uri| !old.contains(uri)).collect();
        for uri in &removed {
            shown.push(prompt::LoginChange::UriRemoved { uri: (*uri).clone() });
        }
        for uri in &added {
            shown.push(prompt::LoginChange::UriAdded { uri: (**uri).clone() });
        }
        // The same URIs in another order still change the item.
        if removed.is_empty() && added.is_empty() && !new.iter().copied().eq(old.iter()) {
            shown.push(named("URI order"));
        }
    }
    for (what, set) in [
        ("password", changes.password.is_some()),
        ("TOTP", changes.totp.is_some()),
        ("notes", changes.notes.is_some()),
    ] {
        if set {
            shown.push(named(what));
        }
    }
    let kind_of = |name: &str| {
        found
            .and_then(|item| item.custom_fields.iter().find(|field| field.name == name))
            .map(|field| field.kind)
    };
    for field in &changes.fields {
        let kind = match (field.hidden, kind_of(&field.name)) {
            (Some(true), _) | (None, Some(FieldKind::Hidden)) => "hidden field",
            (None, Some(FieldKind::Boolean)) => "checkbox",
            _ => "field",
        };
        shown.push(named(&format!("{kind} {}", field.name)));
    }
    for name in &changes.remove_fields {
        shown.push(named(&format!("removal of field {name}")));
    }
    match changes.favorite {
        Some(true) => shown.push(named("favorite")),
        Some(false) => shown.push(named("no longer a favorite")),
        None => {}
    }
    shown
}

/// A change the dialog names without a value.
fn named(what: &str) -> prompt::LoginChange {
    prompt::LoginChange::Named { what: what.to_owned() }
}

/// The item a write is about.
struct Target {
    /// Its name, as the dialog and the audit log show it.
    name: String,
    /// Its id; `None` for an item yet to be created.
    id: Option<String>,
    /// What the audit log records as the purpose.
    purpose: String,
}

/// Answers `vault-create-login`.
pub(crate) fn create(
    state: &DaemonState,
    caller: &Caller<'_>,
    login: &VaultLogin,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Create(login))
}

/// Answers `vault-edit-login`.
pub(crate) fn edit(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    changes: &VaultLoginChanges,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Edit { item, changes })
}

/// Answers `vault-trash`.
pub(crate) fn trash(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Trash { item })
}

/// Answers `vault-generate-password`: a password made to `rules` from the system's
/// random source. It needs no vault and asks nothing: the password is new, so nothing is
/// released.
pub(crate) fn generate(rules: &PasswordRules) -> Result<SecretText, ControlError> {
    let password = generate_password(&generator_rules(rules), &mut system_rng())
        .map_err(|error| ControlError::new(ErrorCode::Failed, error.to_string()))?;
    Ok(SecretText::new(String::from(password.as_str())))
}

/// The rules of the wire as the generator takes them.
fn generator_rules(rules: &PasswordRules) -> generator::PasswordRules {
    generator::PasswordRules {
        // Past `usize` on no platform this runs on; the generator refuses it anyway.
        length: usize::try_from(rules.length).unwrap_or(usize::MAX),
        lowercase: rules.lowercase,
        uppercase: rules.uppercase,
        digits: rules.digits,
        symbols: rules.symbols,
        avoid_ambiguous: rules.avoid_ambiguous,
    }
}

/// A record of a write to `target` for `caller`.
fn write_event(caller: &Caller<'_>, outcome: AuditOutcome, target: &Target) -> AuditEvent {
    AuditEvent {
        subject_id: target.id.clone(),
        purpose: Some(target.purpose.clone()),
        ..vault_event(AuditAction::Write, outcome, &target.name, caller)
    }
}

fn carry_out(
    state: &DaemonState,
    caller: &Caller<'_>,
    wanted: &Wanted<'_>,
) -> Result<VaultWritten, ControlError> {
    let vault = open_vault(state)?;
    let refuse = |target: &Target, refusal: Refusal| {
        state.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            ..write_event(caller, AuditOutcome::Refused, target)
        });
        refusal.error.with_reason(refusal.reason)
    };
    // The item as the request names it, until it is found.
    let asked = Target {
        name: match wanted {
            Wanted::Create(login) => login.name.clone(),
            Wanted::Edit { item, .. } | Wanted::Trash { item } => (*item).to_owned(),
        },
        id: None,
        purpose: wanted.purpose(),
    };
    check_unlocked(vault).map_err(|refusal| refuse(&asked, refusal))?;

    let (target, action) = match wanted {
        Wanted::Create(login) => {
            check_new_login(login).map_err(|refusal| refuse(&asked, refusal))?;
            (asked, wanted.action(None))
        }
        Wanted::Edit { item, .. } | Wanted::Trash { item } => {
            let items = vault
                .service
                .items()
                .map_err(|error| refuse(&asked, Refusal::new("unavailable", error.to_string())))?;
            let found = find_item(&items, item).map_err(|refusal| refuse(&asked, refusal))?;
            let target = Target {
                name: shown_name(found).to_owned(),
                id: Some(found.id.clone()),
                purpose: asked.purpose,
            };
            check_login(found, wanted).map_err(|refusal| refuse(&target, refusal))?;
            if let Wanted::Edit { changes, .. } = wanted {
                check_changes(found, changes).map_err(|refusal| refuse(&target, refusal))?;
                // The content an edit starts from has to read back as it is stored.
                vault.service.check_readable_login(&found.id).map_err(|error| {
                    refuse(
                        &target,
                        Refusal::new(
                            "refused",
                            format!("(vault edit {:?}): {error}", shown_name(found)),
                        ),
                    )
                })?;
            }
            (target, wanted.action(Some(found)))
        }
    };

    let approval = approve(state, vault, caller, wanted, action, &target)?;

    let id = target.id.as_deref().unwrap_or_default();
    let written = match wanted {
        Wanted::Create(login) => {
            // Wiped when dropped, once the write is sent.
            let item = login_of(login);
            vault.service.write(&PlannedWrite::Create(&item))
        }
        Wanted::Edit { changes, .. } => {
            let change = |item: LoginItem| apply_changes(item, changes);
            vault.service.write(&PlannedWrite::Edit { id, change: &change })
        }
        Wanted::Trash { .. } => vault.service.write(&PlannedWrite::Trash { id }),
    };
    let written = match written {
        Ok(written) => written,
        Err(error) => {
            let (reason, failure) = write_failure(wanted.operation(), &vault.server, &error);
            state.audit.record(AuditEvent {
                reason: Some(reason.to_owned()),
                approval: Some(approval.to_owned()),
                ..write_event(caller, AuditOutcome::Failed, &target)
            });
            return Err(failure.with_reason(reason));
        }
    };
    // The answer and the key list show what the sync after the write brought.
    state.rebuild_keys();
    let name = match wanted {
        Wanted::Edit { changes, .. } => changes.name.clone().unwrap_or(target.name),
        Wanted::Create(_) | Wanted::Trash { .. } => target.name,
    };
    let done = Target { name, id: Some(written.item_id.clone()), purpose: target.purpose };
    state.audit.record(AuditEvent {
        approval: Some(approval.to_owned()),
        ..write_event(caller, AuditOutcome::Allowed, &done)
    });
    Ok(VaultWritten {
        item: done.name,
        item_id: written.item_id,
        sync_problem: written.sync_problem,
    })
}

/// Refuses a vault that is not unlocked. A write is something the user sets out to do, so
/// unlocking is a step of its own first, rather than a dialog that asks for the master
/// password about an item the daemon cannot read yet.
fn check_unlocked(vault: &OpenVault) -> Result<(), Refusal> {
    match vault.service.state() {
        VaultState::Unlocked { .. } => Ok(()),
        VaultState::LoggedOut { .. } => {
            Err(Refusal { reason: "logged-out", error: logged_out(vault, "write to it") })
        }
        VaultState::Locked { .. } => Err(Refusal {
            reason: "vault-locked",
            error: ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to write to it | received: locked; \
                     `chaveiro vault unlock` first",
                    vault.server
                ),
            ),
        }),
    }
}

/// Refuses a new login no client would save: no name, a custom field without a name.
fn check_new_login(login: &VaultLogin) -> Result<(), Refusal> {
    if login.name.trim().is_empty() {
        return Err(Refusal::new(
            "invalid-item",
            "(item name): expected a name for the new login | received: an empty one".to_owned(),
        ));
    }
    check_field_names(&login.fields)
}

fn check_field_names(fields: &[VaultCustomField]) -> Result<(), Refusal> {
    match fields.iter().position(|field| field.name.trim().is_empty()) {
        Some(index) => Err(Refusal::new(
            "invalid-item",
            format!(
                "(custom field {}): expected a name, as in name=value | received: an empty one",
                index + 1
            ),
        )),
        None => Ok(()),
    }
}

/// Refuses an item that is not a login, since this client writes logins only, and one the
/// account would refuse to write: an organization's item, an account or item format this
/// client does not write.
fn check_login(item: &VaultItem, wanted: &Wanted<'_>) -> Result<(), Refusal> {
    let operation = wanted.operation();
    if item.item_type != ItemType::Login {
        return Err(Refusal::new(
            "not-a-login",
            format!(
                "({operation} {:?}): expected a login item | received: {}; edit other kinds in \
                 the web vault",
                shown_name(item),
                item_kind(item.item_type)
            ),
        ));
    }
    let refusal = match wanted {
        Wanted::Trash { .. } => &item.trash_refusal,
        Wanted::Edit { .. } | Wanted::Create(_) => &item.edit_refusal,
    };
    match refusal {
        Some(refusal) => Err(Refusal::new(
            "refused",
            format!("({operation} {:?}): {refusal}; change it in the web vault", shown_name(item)),
        )),
        None => Ok(()),
    }
}

/// An item's kind in words.
fn item_kind(item_type: ItemType) -> String {
    match item_type {
        ItemType::Login => "a login".to_owned(),
        ItemType::SecureNote => "a secure note".to_owned(),
        ItemType::Card => "a card".to_owned(),
        ItemType::Identity => "an identity".to_owned(),
        ItemType::SshKey => "an SSH key".to_owned(),
        ItemType::BankAccount => "a bank account".to_owned(),
        ItemType::DriversLicense => "a driver's licence".to_owned(),
        ItemType::Passport => "a passport".to_owned(),
        ItemType::Unknown(number) => format!("an item of type {number}"),
    }
}

/// Refuses an edit that changes nothing, that empties the name, or that removes a custom
/// field the item does not have.
fn check_changes(item: &VaultItem, changes: &VaultLoginChanges) -> Result<(), Refusal> {
    let name = shown_name(item);
    if changes.touched().is_empty() {
        return Err(Refusal::new(
            "nothing-to-change",
            format!(
                "(vault edit {name:?}): expected at least one field to change | received: none"
            ),
        ));
    }
    if changes.name.as_deref().is_some_and(|new| new.trim().is_empty()) {
        return Err(Refusal::new(
            "invalid-item",
            format!("(vault edit {name:?}): expected a new name | received: an empty one"),
        ));
    }
    check_field_names(&changes.fields)?;
    for field in &changes.fields {
        let Some(old) = item.custom_fields.iter().find(|old| old.name == field.name) else {
            continue;
        };
        match (old.kind, field.hidden) {
            // A linked field shows another field and holds no value to set.
            (FieldKind::Linked, _) => {
                return Err(Refusal::new(
                    "invalid-item",
                    format!(
                        "(vault edit {name:?} field {:?}): expected a field that holds a value | \
                         received: a linked field; change it in the web vault",
                        field.name
                    ),
                ));
            }
            // A checkbox stays one unless the request asks for text.
            (FieldKind::Boolean, None) if checkbox_value(&field.value).is_none() => {
                return Err(Refusal::new(
                    "invalid-item",
                    format!(
                        "(vault edit {name:?} field {:?}): expected true or false for a checkbox \
                         | received: {:?}",
                        field.name,
                        field.value.expose()
                    ),
                ));
            }
            _ => {}
        }
    }
    let known: Vec<&str> = item
        .custom_fields
        .iter()
        .filter(|field| field.kind != FieldKind::Linked)
        .map(|field| field.name.as_str())
        .collect();
    if let Some(missing) =
        changes.remove_fields.iter().find(|asked| !known.contains(&asked.as_str()))
    {
        let known: Vec<String> = known.iter().map(|name| format!("{name:?}")).collect();
        return Err(Refusal::new(
            "unknown-field",
            format!(
                "(vault edit {name:?}): expected a custom field to remove, one of {} | \
                 received: {missing:?}",
                if known.is_empty() { "none".to_owned() } else { known.join(" | ") }
            ),
        ));
    }
    Ok(())
}

/// What `cli_gate` asks before a write, and the approval the audit log records. A write
/// always asks: `none` releases values without a question, and is no permission to
/// change them.
const fn write_question(gate: Gate) -> (prompt::Ask, &'static str) {
    match gate {
        Gate::None | Gate::Confirm => (prompt::Ask::Confirm, "confirm"),
        // The configuration refuses `passphrase` as `cli_gate`.
        Gate::Master | Gate::Passphrase => (prompt::Ask::MasterPassword, "master-password"),
    }
}

/// Asks the user about `wanted`, on `target`, as `action` describes it. Returns the
/// approval for the audit log, or the error the client gets, after recording a refusal
/// worth recording.
fn approve(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    wanted: &Wanted<'_>,
    action: prompt::Action,
    target: &Target,
) -> Result<&'static str, ControlError> {
    let (mut ask, mut approval) = write_question(state.vault_cli_gate());
    // A terminal never answers yes or no: the master password stands in for the click.
    if ask == prompt::Ask::Confirm
        && state.agent.prompter_with(caller.terminal) == Prompter::Terminal
    {
        (ask, approval) = (prompt::Ask::MasterPassword, "master-password");
    }
    let question = Question {
        ask,
        subject: prompt::Subject::VaultItem { item: target.name.clone() },
        action,
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        asker: caller.asker(),
        code_source: None,
    };
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            match ask {
                prompt::Ask::MasterPassword => judge_master_password(vault, response),
                _ => Judgement::Accept,
            }
        });
    if outcome == QuestionOutcome::Accepted {
        return Ok(approval);
    }
    if outcome.is_worth_recording() {
        state.audit.record(AuditEvent {
            reason: outcome.audit_reason().map(str::to_owned),
            ..write_event(caller, audit_outcome_of(&outcome), target)
        });
    }
    let wanted_answer =
        if ask == prompt::Ask::Confirm { "an approval" } else { "the master password" };
    let asker = state.agent.prompter_with(caller.terminal);
    Err(not_answered(wanted.operation(), wanted_answer, outcome, asker))
}

/// The audit reason and the client's error for a write the server or the client refused.
/// Each says what to do next.
fn write_failure(
    operation: &str,
    server: &str,
    error: &WriteError,
) -> (&'static str, ControlError) {
    let failed = |message: String| ControlError::new(ErrorCode::Failed, message);
    match error {
        WriteError::Conflict(reason) => (
            "conflict",
            failed(format!(
                "({operation}): {reason}; `chaveiro vault sync` brings the newer item, then \
                 run the command again"
            )),
        ),
        WriteError::ItemMissing(reason) => (
            "item-missing",
            failed(format!("({operation}): {reason}; `chaveiro vault sync` shows what is left")),
        ),
        // Locked or logged out while the user was being asked; nothing was sent.
        WriteError::NotUnlocked(reason) => (
            "vault-locked",
            ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "({operation}): {reason}; nothing was written, run the command again once \
                     the vault is open"
                ),
            ),
        ),
        WriteError::Refused(reason) => ("refused", failed(format!("({operation}): {reason}"))),
        WriteError::LoginRequired(reason) => (
            "login-required",
            failed(format!(
                "({operation}): expected a session {server} accepts | received: {reason}; \
                 `chaveiro vault login` starts a new one, then run the command again"
            )),
        ),
        WriteError::Unavailable(reason) => (
            "unavailable",
            failed(format!(
                "({operation}): {reason}; if the server may have taken the write, \
                 `chaveiro vault sync` and look before trying again"
            )),
        ),
    }
}

/// A new custom field of the wire as the vault stores it: hidden when asked, shown text
/// otherwise.
fn custom_field(field: &VaultCustomField) -> CustomField {
    let value = field.value.expose();
    if field.hidden == Some(true) {
        CustomField::hidden(field.name.clone(), Zeroizing::new(value.to_owned()))
    } else {
        CustomField::text(field.name.clone(), value)
    }
}

/// The value `field` sets on a custom field that holds `old`. The field keeps its kind
/// unless `field` asks for hidden or shown text: a hidden field stays hidden, a checkbox
/// stays a checkbox.
fn changed_value(old: &CustomValue, field: &VaultCustomField) -> Result<CustomValue, WriteError> {
    let value = field.value.expose();
    let hidden = || CustomValue::Hidden(Some(Zeroizing::new(value.to_owned())));
    let shown = || CustomValue::Text(Some(value.to_owned()));
    match (field.hidden, old) {
        (Some(true), _) | (None, CustomValue::Hidden(_)) => Ok(hidden()),
        (None, CustomValue::Boolean(_)) => checkbox_value(&field.value)
            .map(|flag| CustomValue::Boolean(Some(flag)))
            .ok_or_else(|| {
                WriteError::Refused(format!(
                    "(field {:?}): expected true or false for a checkbox | received: {value:?}",
                    field.name
                ))
            }),
        (Some(false) | None, _) => Ok(shown()),
    }
}

/// `value` as a checkbox takes it: `true` or `false`, in any case.
fn checkbox_value(value: &SecretText) -> Option<bool> {
    let value = value.expose().trim();
    if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else if value.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// A secret of the wire as the vault stores it; an empty one is none.
fn secret(value: &SecretText) -> Option<Zeroizing<String>> {
    Some(value.expose())
        .filter(|value| !value.is_empty())
        .map(|value| Zeroizing::new(value.to_owned()))
}

/// A text of the wire as the vault stores it; an empty one is none.
fn text(value: &str) -> Option<String> {
    Some(value).filter(|value| !value.is_empty()).map(str::to_owned)
}

/// The URIs of the wire, matched as `kept` matched the same URI, and as the account's
/// default otherwise. Empty ones are dropped.
fn uris_of(uris: &[String], kept: &[LoginUri]) -> Vec<LoginUri> {
    uris.iter()
        .filter(|uri| !uri.is_empty())
        .map(|uri| LoginUri {
            uri: Some(uri.clone()),
            match_type: kept
                .iter()
                .find(|old| old.uri.as_deref() == Some(uri.as_str()))
                .and_then(|old| old.match_type),
        })
        .collect()
}

/// The new login of a create, as the vault writes it.
fn login_of(login: &VaultLogin) -> LoginItem {
    LoginItem {
        name: login.name.clone(),
        notes: login.notes.as_ref().and_then(secret),
        username: login.username.as_deref().and_then(text),
        password: login.password.as_ref().and_then(secret),
        totp: login.totp.as_ref().and_then(secret),
        uris: uris_of(&login.uris, &[]),
        fields: login.fields.iter().map(custom_field).collect(),
        favorite: login.favorite,
        folder_id: None,
    }
}

/// `item` with `changes` made: what is set replaces, an empty text clears, the rest stays
/// as read, nulls and linked fields included. A custom field set by a name the item has
/// takes the new value in that field's place, and keeps its kind unless the change asks
/// for another; another goes at the end.
fn apply_changes(
    mut item: LoginItem,
    changes: &VaultLoginChanges,
) -> Result<LoginItem, WriteError> {
    if let Some(name) = &changes.name {
        if name.trim().is_empty() {
            return Err(WriteError::Refused(
                "(item name): expected a new name | received: an empty one".to_owned(),
            ));
        }
        item.name.clone_from(name);
    }
    if let Some(username) = &changes.username {
        item.username = text(username);
    }
    if let Some(password) = &changes.password {
        item.password = secret(password);
    }
    if let Some(totp) = &changes.totp {
        item.totp = secret(totp);
    }
    if let Some(notes) = &changes.notes {
        item.notes = secret(notes);
    }
    if let Some(uris) = &changes.uris {
        item.uris = uris_of(uris, &item.uris);
    }
    if let Some(favorite) = changes.favorite {
        item.favorite = favorite;
    }
    item.fields.retain(|field| {
        matches!(field.value, CustomValue::Linked(_))
            || !changes.remove_fields.iter().any(|name| field.is_named(name))
    });
    for field in &changes.fields {
        let holds_a_value = |old: &&mut CustomField| {
            old.is_named(&field.name) && !matches!(old.value, CustomValue::Linked(_))
        };
        match item.fields.iter_mut().find(holds_a_value) {
            Some(old) => old.value = changed_value(&old.value, field)?,
            None => item.fields.push(custom_field(field)),
        }
    }
    Ok(item)
}

#[cfg(test)]
mod tests {
    use chaveiro_vault::model::UriMatch;

    use super::*;

    fn hidden(name: &str, value: &str) -> VaultCustomField {
        VaultCustomField {
            name: name.into(),
            value: SecretText::new(value.into()),
            hidden: Some(true),
        }
    }

    fn github() -> LoginItem {
        LoginItem {
            name: "GitHub".into(),
            username: Some("ana".into()),
            password: Some(Zeroizing::new("hunter2".into())),
            notes: Some(Zeroizing::new("recovery codes in the safe".into())),
            uris: vec![
                LoginUri {
                    uri: Some("https://github.com".into()),
                    match_type: Some(UriMatch::Host),
                },
                LoginUri { uri: Some("https://gist.github.com".into()), match_type: None },
            ],
            fields: vec![
                CustomField::hidden("pin", Zeroizing::new("1234".into())),
                CustomField::text("team", "infra"),
            ],
            ..LoginItem::default()
        }
    }

    #[test]
    fn an_edit_changes_what_it_sets_and_keeps_the_rest() {
        let changes = VaultLoginChanges {
            username: Some(String::new()),
            password: Some(SecretText::new("correct horse".into())),
            uris: Some(vec!["https://github.com".into(), "https://api.github.com".into()]),
            fields: vec![hidden("team", "platform"), hidden("backup", "5678")],
            remove_fields: vec!["pin".into()],
            favorite: Some(true),
            ..VaultLoginChanges::default()
        };

        let edited = apply_changes(github(), &changes).unwrap();

        assert_eq!(edited.name, "GitHub");
        assert_eq!(edited.username, None, "(empty user name): expected it cleared");
        assert_eq!(edited.password.as_deref().map(String::as_str), Some("correct horse"));
        assert_eq!(
            edited.notes.as_deref().map(String::as_str),
            Some("recovery codes in the safe"),
            "(notes not in the changes): expected them kept"
        );
        assert_eq!(
            edited.uris,
            [
                LoginUri {
                    uri: Some("https://github.com".into()),
                    match_type: Some(UriMatch::Host)
                },
                LoginUri { uri: Some("https://api.github.com".into()), match_type: None },
            ],
            "(URIs): expected a kept URI to keep how it is matched"
        );
        let fields: Vec<(&str, bool)> = edited
            .fields
            .iter()
            .map(|field| {
                (
                    field.name.as_deref().unwrap_or_default(),
                    matches!(field.value, CustomValue::Hidden(_)),
                )
            })
            .collect();
        assert_eq!(fields, [("team", true), ("backup", true)]);
        assert!(edited.favorite);
    }

    fn field(name: &str, value: &str, hidden: Option<bool>) -> VaultCustomField {
        VaultCustomField { name: name.into(), value: SecretText::new(value.into()), hidden }
    }

    /// Regression: `vault edit --field pin=…` on a hidden field turned it into shown text,
    /// since the edit replaced the whole field, kind included.
    #[test]
    fn an_edit_keeps_a_fields_kind_unless_asked_for_another() {
        let mut item = github();
        item.fields.push(CustomField::boolean("admin", false));
        item.fields.insert(
            0,
            CustomField { name: Some("shown-as".into()), value: CustomValue::Linked(Some(100)) },
        );
        let changes = VaultLoginChanges {
            fields: vec![
                field("pin", "9999", None),
                field("admin", "TRUE", None),
                field("team", "platform", Some(true)),
                field("shown-as", "new", None),
            ],
            remove_fields: vec!["shown-as".into()],
            ..VaultLoginChanges::default()
        };

        let edited = apply_changes(item, &changes).unwrap();

        assert_eq!(
            edited.fields,
            [
                // A linked field is neither set nor removed by name, and keeps its place.
                CustomField {
                    name: Some("shown-as".into()),
                    value: CustomValue::Linked(Some(100))
                },
                CustomField::hidden("pin", Zeroizing::new("9999".into())),
                CustomField::hidden("team", Zeroizing::new("platform".into())),
                CustomField::boolean("admin", true),
                CustomField::text("shown-as", "new"),
            ]
        );

        let mut item = github();
        item.fields.push(CustomField::boolean("admin", false));
        let not_a_flag =
            VaultLoginChanges { fields: vec![field("admin", "yes", None)], ..Default::default() };
        assert_eq!(
            apply_changes(item.clone(), &not_a_flag).map(drop),
            Err(WriteError::Refused(
                "(field \"admin\"): expected true or false for a checkbox | received: \"yes\""
                    .into()
            ))
        );
        // Asked for text, a checkbox becomes text.
        let as_text = VaultLoginChanges {
            fields: vec![field("admin", "yes", Some(false))],
            ..Default::default()
        };
        assert_eq!(
            apply_changes(item, &as_text).unwrap().fields[2],
            CustomField::text("admin", "yes")
        );
    }

    #[test]
    fn a_checkbox_set_to_another_value_or_a_linked_field_set_at_all_is_refused_before_asking() {
        let mut item = crate::vault::tests::login_item("login-1", "GitHub");
        item.custom_fields = vec![
            chaveiro_vault::model::FieldSummary { name: "admin".into(), kind: FieldKind::Boolean },
            chaveiro_vault::model::FieldSummary { name: "user".into(), kind: FieldKind::Linked },
        ];
        let set = |field: VaultCustomField| VaultLoginChanges {
            fields: vec![field],
            ..VaultLoginChanges::default()
        };
        let refusal =
            |changes| check_changes(&item, &changes).map_err(|refusal| refusal.error.message);

        assert_eq!(refusal(set(field("admin", "false", None))), Ok(()));
        assert_eq!(refusal(set(field("admin", "on", Some(false)))), Ok(()));
        assert_eq!(
            refusal(set(field("admin", "on", None))),
            Err("(vault edit \"GitHub\" field \"admin\"): expected true or false for a checkbox \
                 | received: \"on\""
                .to_owned())
        );
        assert_eq!(
            refusal(set(field("user", "x", None))),
            Err("(vault edit \"GitHub\" field \"user\"): expected a field that holds a value | \
                 received: a linked field; change it in the web vault"
                .to_owned())
        );
    }

    #[test]
    fn the_dialog_is_shown_the_values_written_and_the_secrets_by_name() {
        let login = VaultLogin {
            name: "Mail".into(),
            username: Some("ana".into()),
            password: Some(SecretText::new("s3cret".into())),
            totp: Some(SecretText::new(String::new())),
            uris: vec!["https://mail.example".into(), String::new()],
            fields: vec![field("pin", "1234", Some(true)), field("team", "infra", None)],
            favorite: true,
            ..VaultLogin::default()
        };
        assert_eq!(
            new_login_changes(&login),
            [
                prompt::LoginChange::Username { username: Some("ana".into()) },
                prompt::LoginChange::UriAdded { uri: "https://mail.example".into() },
                named("password"),
                named("hidden field pin"),
                named("field team"),
                named("favorite"),
            ]
        );

        let mut found = crate::vault::tests::login_item("login-1", "GitHub");
        found.uris = vec!["https://github.com".into(), "https://gist.github.com".into()];
        found.custom_fields = vec![chaveiro_vault::model::FieldSummary {
            name: "pin".into(),
            kind: FieldKind::Hidden,
        }];
        let changes = VaultLoginChanges {
            name: Some("GitHub work".into()),
            username: Some(String::new()),
            notes: Some(SecretText::new("new notes".into())),
            uris: Some(vec!["https://github.com".into(), "https://api.github.com".into()]),
            fields: vec![field("pin", "0000", None)],
            remove_fields: vec!["old".into()],
            favorite: Some(false),
            ..VaultLoginChanges::default()
        };
        let shown = edit_changes(&changes, Some(&found));
        assert_eq!(
            shown,
            [
                prompt::LoginChange::Rename { name: "GitHub work".into() },
                prompt::LoginChange::Username { username: None },
                prompt::LoginChange::UriRemoved { uri: "https://gist.github.com".into() },
                prompt::LoginChange::UriAdded { uri: "https://api.github.com".into() },
                named("notes"),
                named("hidden field pin"),
                named("removal of field old"),
                named("no longer a favorite"),
            ]
        );
        let debug = format!("{shown:?}");
        assert!(
            !debug.contains("new notes") && !debug.contains("0000"),
            "(dialog changes): expected no secret value | received: {debug}"
        );
        let reordered = VaultLoginChanges {
            uris: Some(vec!["https://gist.github.com".into(), "https://github.com".into()]),
            ..VaultLoginChanges::default()
        };
        assert_eq!(edit_changes(&reordered, Some(&found)), [named("URI order")]);
    }

    #[test]
    fn an_edit_that_empties_the_name_is_refused() {
        let changes = VaultLoginChanges { name: Some(" ".into()), ..VaultLoginChanges::default() };
        let refused = apply_changes(github(), &changes).map(drop).unwrap_err();
        assert_eq!(
            refused,
            WriteError::Refused("(item name): expected a new name | received: an empty one".into())
        );
    }

    #[test]
    fn a_new_login_takes_its_secrets_and_drops_empty_values() {
        let login = VaultLogin {
            name: "Mail".into(),
            username: Some(String::new()),
            password: Some(SecretText::new("correct horse".into())),
            totp: Some(SecretText::new(String::new())),
            uris: vec!["https://mail.example.com".into(), String::new()],
            fields: vec![VaultCustomField {
                name: "account".into(),
                value: SecretText::new("42".into()),
                hidden: None,
            }],
            favorite: true,
            ..VaultLogin::default()
        };
        let item = login_of(&login);
        assert_eq!(item.username, None);
        assert_eq!(item.password.as_deref().map(String::as_str), Some("correct horse"));
        assert_eq!(item.totp, None);
        assert_eq!(
            item.uris,
            [LoginUri { uri: Some("https://mail.example.com".into()), match_type: None }]
        );
        assert_eq!(item.fields, [CustomField::text("account", "42")]);
        assert!(item.favorite);
    }

    #[test]
    fn a_write_asks_at_least_one_click_whatever_the_gate() {
        assert_eq!(write_question(Gate::None), (prompt::Ask::Confirm, "confirm"));
        assert_eq!(write_question(Gate::Confirm), (prompt::Ask::Confirm, "confirm"));
        assert_eq!(write_question(Gate::Master), (prompt::Ask::MasterPassword, "master-password"));
    }

    #[test]
    fn generated_passwords_follow_the_rules_and_bad_rules_are_named() {
        let rules = PasswordRules {
            length: 32,
            symbols: false,
            avoid_ambiguous: true,
            ..PasswordRules::default()
        };
        let password = generate(&rules).unwrap();
        assert_eq!(password.expose().len(), 32);
        assert!(
            password.expose().chars().all(|c| c.is_ascii_alphanumeric() && !"lIO01".contains(c)),
            "(no symbols, no ambiguous characters) received a password breaking them"
        );
        let none = PasswordRules {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordRules::default()
        };
        let error = generate(&none).unwrap_err();
        assert!(
            error.message.contains("expected at least one of lowercase"),
            "received: {error:?}"
        );
    }

    #[test]
    fn write_failures_say_what_to_do_next() {
        let cases = [
            (WriteError::Conflict("(item x): newer".into()), "conflict", "vault sync"),
            (WriteError::ItemMissing("(vault write): gone".into()), "item-missing", "vault sync"),
            (WriteError::Refused("(vault write): sealed".into()), "refused", "sealed"),
            (WriteError::LoginRequired("ended".into()), "login-required", "vault login"),
            (WriteError::Unavailable("timeout".into()), "unavailable", "look before trying"),
            (
                WriteError::NotUnlocked("locked; `chaveiro vault unlock` first".into()),
                "vault-locked",
                "`chaveiro vault unlock` first; nothing was written",
            ),
        ];
        for (error, reason, advice) in cases {
            let (got, failure) = write_failure("vault edit", "https://vault.example.com", &error);
            assert_eq!(got, reason);
            let code =
                if reason == "vault-locked" { ErrorCode::VaultLocked } else { ErrorCode::Failed };
            assert_eq!(failure.code, code, "({reason}): expected {code:?}");
            assert!(
                failure.message.starts_with("(vault edit)") && failure.message.contains(advice),
                "({reason}): expected the operation and {advice:?} | received: {}",
                failure.message
            );
        }
    }

    #[test]
    fn every_item_kind_has_words() {
        assert_eq!(item_kind(ItemType::SshKey), "an SSH key");
        assert_eq!(item_kind(ItemType::Unknown(9)), "an item of type 9");
    }

    /// The handlers through the control channel's `respond`, on a daemon whose dialog
    /// follows a script and whose vault is a [`FakeVaultAccount`].
    mod through_the_daemon {
        use std::sync::Arc;

        use chaveiro_core::policy::KeyPolicy;
        use chaveiro_proto::{Request, Response};
        use chaveiro_ssh::agent::Requester;
        use chaveiro_vault::model::SecretField;

        use super::*;
        use crate::control::respond;
        use crate::daemon::tests::{Sandbox, VAULT_SECTION, config_with_key};
        use crate::daemon::{Daemon, Replacements};
        use crate::test_support::{DialogAnswer, ScriptedDialog};
        use crate::vault::tests::{FakeVaultAccount, FakeVaultServer, MASTER_PASSWORD, login_item};

        /// The password of the login `GitHub` the fake vault holds.
        const STORED_PASSWORD: &str = "hunter2";
        /// The password a test writes.
        const NEW_PASSWORD: &str = "correct horse";

        /// An unlocked vault with the SSH key `deploy` (`item-1`), the login `GitHub`
        /// (`login-1`) and a second login named `github` (`login-2`).
        fn unlocked_account() -> FakeVaultAccount {
            let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
            FakeVaultAccount::locked()
                .already_unlocked()
                .with_key("item-1", "deploy", free)
                .with_item_of(
                    login_item("login-1", "GitHub"),
                    &[(SecretField::Password, STORED_PASSWORD)],
                )
                .with_item_of(login_item("login-2", "github"), &[])
        }

        struct Running {
            sandbox: Sandbox,
            daemon: Daemon,
            dialog: ScriptedDialog,
            server: Arc<FakeVaultServer>,
        }

        impl Running {
            fn start(
                name: &str,
                extra: &str,
                account: FakeVaultAccount,
                answers: &[DialogAnswer],
            ) -> Self {
                let config = format!("{}{VAULT_SECTION}{extra}", config_with_key("work"));
                let sandbox = Sandbox::new(name, &config);
                let dialog = ScriptedDialog::answering(answers);
                let server = account.server();
                let replacements = Replacements {
                    approver: Some(Box::new(dialog.clone())),
                    vault_account: Some(Box::new(account)),
                    window_launcher: None,
                };
                let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
                Self { sandbox, daemon, dialog, server }
            }

            fn call(&self, request: &Request) -> Response {
                self.call_as(request, false)
            }

            /// `request` from a client, or from the daemon's own window when `window`.
            fn call_as(&self, request: &Request, window: bool) -> Response {
                let requester = Requester::default();
                let caller =
                    Caller { requester: &requester, hung_up: &|| false, terminal: None, window };
                respond(self.daemon.state(), request, &caller)
            }

            /// The audit records of writes.
            fn writes_audited(&self) -> Vec<String> {
                std::fs::read_to_string(self.sandbox.options.paths.audit_log())
                    .unwrap_or_default()
                    .lines()
                    .filter(|line| line.contains(r#""action":"write""#))
                    .map(str::to_owned)
                    .collect()
            }

            fn served_keys(&self) -> Vec<String> {
                self.daemon.state().agent.statuses().into_iter().map(|key| key.name).collect()
            }
        }

        fn written(response: Response) -> VaultWritten {
            match response {
                Response::VaultWritten(written) => written,
                other => panic!("(response): expected vault-written | received: {other:?}"),
            }
        }

        fn refused(response: Response, code: ErrorCode, reason: &str) -> ControlError {
            match response {
                Response::Error(error) => {
                    assert_eq!(
                        (error.code, error.reason.as_deref()),
                        (code, Some(reason)),
                        "(error): expected {code:?} with reason {reason} | received: {error:?}"
                    );
                    error
                }
                other => panic!("(response): expected an error {code:?} | received: {other:?}"),
            }
        }

        fn create(name: &str) -> Request {
            Request::VaultCreateLogin {
                login: VaultLogin {
                    name: name.into(),
                    password: Some(SecretText::new(NEW_PASSWORD.into())),
                    fields: vec![hidden("pin", "1234")],
                    ..VaultLogin::default()
                },
            }
        }

        fn change_password(item: &str) -> Request {
            Request::VaultEditLogin {
                item: item.into(),
                changes: VaultLoginChanges {
                    password: Some(SecretText::new(NEW_PASSWORD.into())),
                    ..VaultLoginChanges::default()
                },
            }
        }

        /// Fails the test when `line` holds a secret the test wrote or the vault holds.
        fn assert_no_secret(line: &str) {
            for secret in [STORED_PASSWORD, NEW_PASSWORD, "1234", MASTER_PASSWORD] {
                assert!(
                    !line.contains(secret),
                    "(audit record): expected no secret | received: {line}"
                );
            }
        }

        #[test]
        fn an_approved_create_is_written_named_in_the_dialog_and_audited_without_a_secret() {
            let running =
                Running::start("write-create", "", unlocked_account(), &[DialogAnswer::Approve]);

            let written = written(running.call(&create("Mail")));

            assert_eq!(
                written,
                VaultWritten {
                    item: "Mail".into(),
                    item_id: "new-login-1".into(),
                    sync_problem: None
                }
            );
            let shown = running.dialog.shown();
            assert_eq!(shown.len(), 1);
            assert_eq!(
                (shown[0].ask, &shown[0].subject, &shown[0].action),
                (
                    prompt::Ask::Confirm,
                    &prompt::Subject::VaultItem { item: "Mail".into() },
                    &prompt::Action::SaveLogin {
                        new: true,
                        changes: vec![named("password"), named("hidden field pin")]
                    }
                )
            );
            let sent = running.server.written_login("new-login-1").unwrap();
            assert_eq!(sent.password.as_deref().map(String::as_str), Some(NEW_PASSWORD));
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            for part in [
                r#""outcome":"allowed""#,
                r#""subject":"Mail""#,
                r#""subject_id":"new-login-1""#,
                r#""purpose":"create""#,
                r#""approval":"confirm""#,
            ] {
                assert!(
                    audit[0].contains(part),
                    "(audit): expected {part} | received: {}",
                    audit[0]
                );
            }
            assert_no_secret(&audit[0]);
        }

        #[test]
        fn a_denied_edit_writes_nothing_and_is_audited_with_what_it_would_change() {
            let running =
                Running::start("write-edit-denied", "", unlocked_account(), &[DialogAnswer::Deny]);

            let error = refused(
                running.call(&change_password("login-1")),
                ErrorCode::NotApproved,
                "user-denied",
            );

            assert_eq!(
                error.message,
                "(vault edit): expected an approval in the dialog | received: the dialog was denied"
            );
            assert_eq!(running.server.writes(), Vec::<String>::new());
            assert_eq!(
                running.dialog.shown()[0].action,
                prompt::Action::SaveLogin { new: false, changes: vec![named("password")] }
            );
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            assert!(audit[0].contains(r#""outcome":"denied""#), "received: {}", audit[0]);
            assert!(audit[0].contains(r#""purpose":"edit password""#), "received: {}", audit[0]);
            assert!(audit[0].contains(r#""subject_id":"login-1""#), "received: {}", audit[0]);
            assert_no_secret(&audit[0]);
        }

        #[test]
        fn a_master_cli_gate_asks_for_the_master_password_before_a_write() {
            let running = Running::start(
                "write-master-gate",
                "cli_gate = \"master\"\n",
                unlocked_account(),
                &[DialogAnswer::Secret("wrong"), DialogAnswer::Secret(MASTER_PASSWORD)],
            );

            written(running.call(&change_password("login-1")));

            let shown = running.dialog.shown();
            assert_eq!(shown[0].ask, prompt::Ask::MasterPassword);
            assert_eq!(running.server.writes(), ["update login-1"]);
            let audit = running.writes_audited();
            assert!(audit[0].contains(r#""approval":"master-password""#), "received: {}", audit[0]);
        }

        #[test]
        fn a_trash_rebuilds_the_key_list_from_the_sync_after_it() {
            let running =
                Running::start("write-trash", "", unlocked_account(), &[DialogAnswer::Approve]);
            // Someone added a key on the server: the sync after the trash brings it.
            let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
            running.server.hold_only_the_rsa_key("item-9", "laptop", free);
            assert!(!running.served_keys().contains(&"laptop".to_owned()));

            let written = written(running.call(&Request::VaultTrash { item: "login-1".into() }));

            assert_eq!(written.item, "GitHub");
            assert_eq!(running.dialog.shown()[0].action, prompt::Action::TrashItem);
            assert!(
                running.served_keys().contains(&"laptop".to_owned()),
                "(keys after the write): expected the synced key | received: {:?}",
                running.served_keys()
            );
            let audit = running.writes_audited();
            assert!(audit[0].contains(r#""purpose":"trash""#), "received: {}", audit[0]);
        }

        #[test]
        fn what_can_be_refused_without_the_user_never_opens_the_dialog() {
            let cases: [(&str, Request, ErrorCode, &str); 5] = [
                ("ambiguous", change_password("GITHUB"), ErrorCode::Failed, "ambiguous-item"),
                (
                    "unknown",
                    Request::VaultTrash { item: "nothing".into() },
                    ErrorCode::Failed,
                    "unknown-item",
                ),
                (
                    "ssh key",
                    Request::VaultTrash { item: "deploy".into() },
                    ErrorCode::Failed,
                    "not-a-login",
                ),
                (
                    "no change",
                    Request::VaultEditLogin {
                        item: "login-1".into(),
                        changes: VaultLoginChanges::default(),
                    },
                    ErrorCode::Failed,
                    "nothing-to-change",
                ),
                ("no name", create(" "), ErrorCode::Failed, "invalid-item"),
            ];
            for (label, request, code, reason) in cases {
                let running = Running::start(
                    &format!("write-refused-{}", label.replace(' ', "-")),
                    "",
                    unlocked_account(),
                    &[DialogAnswer::Approve],
                );
                refused(running.call(&request), code, reason);
                assert!(running.dialog.shown().is_empty(), "({label}): expected no dialog");
                assert_eq!(running.server.writes(), Vec::<String>::new(), "({label})");
                let audit = running.writes_audited();
                assert!(
                    audit.len() == 1 && audit[0].contains(r#""outcome":"refused""#),
                    "({label}): expected one refused record | received: {audit:?}"
                );
            }

            let locked = FakeVaultAccount::locked();
            let running =
                Running::start("write-refused-locked", "", locked, &[DialogAnswer::Approve]);
            let error =
                refused(running.call(&create("Mail")), ErrorCode::VaultLocked, "vault-locked");
            assert!(
                error.message.ends_with("`chaveiro vault unlock` first"),
                "received: {error:?}"
            );
            assert!(running.dialog.shown().is_empty());
        }

        #[test]
        fn an_item_the_account_would_not_write_is_refused_without_a_dialog() {
            let organization = VaultItem {
                organization_id: Some("org-1".into()),
                edit_refusal: Some(
                    "(vault write): expected a personal item | received: an item of organization \
                     org-1"
                        .into(),
                ),
                trash_refusal: Some("(vault write): expected a personal item".into()),
                ..login_item("team-1", "Team login")
            };
            let account = unlocked_account().with_item_of(organization, &[]);
            let running =
                Running::start("write-organization", "", account, &[DialogAnswer::Approve]);

            let error =
                refused(running.call(&change_password("team-1")), ErrorCode::Failed, "refused");

            assert_eq!(
                error.message,
                "(vault edit \"Team login\"): (vault write): expected a personal item | received: \
                 an item of organization org-1; change it in the web vault"
            );
            refused(
                running.call(&Request::VaultTrash { item: "team-1".into() }),
                ErrorCode::Failed,
                "refused",
            );
            assert!(running.dialog.shown().is_empty(), "(organization item): expected no dialog");
            assert_eq!(running.server.writes(), Vec::<String>::new());
            let audit = running.writes_audited();
            assert_eq!(audit.len(), 2, "received: {audit:?}");
            for line in &audit {
                assert!(
                    line.contains(r#""outcome":"refused""#)
                        && line.contains(r#""reason":"refused""#)
                        && line.contains(r#""subject_id":"team-1""#),
                    "(audit): expected a refused record of team-1 | received: {line}"
                );
            }
        }

        #[test]
        fn a_write_from_the_daemons_own_window_is_asked_about_once() {
            let running =
                Running::start("write-window", "", unlocked_account(), &[DialogAnswer::Approve]);

            written(running.call_as(&change_password("login-1"), true));

            let shown = running.dialog.shown();
            assert_eq!(shown.len(), 1, "(write from the window): expected one dialog");
            assert_eq!(shown[0].ask, prompt::Ask::Confirm);
            assert_eq!(running.server.writes(), ["update login-1"]);
        }

        #[test]
        fn a_conflict_is_audited_as_failed_and_tells_the_user_to_sync() {
            let running =
                Running::start("write-conflict", "", unlocked_account(), &[DialogAnswer::Approve]);
            running.server.answer_writes_with_a_conflict();

            let error =
                refused(running.call(&change_password("login-1")), ErrorCode::Failed, "conflict");

            assert!(error.message.contains("`chaveiro vault sync`"), "received: {error:?}");
            let audit = running.writes_audited();
            assert!(audit[0].contains(r#""outcome":"failed""#), "received: {}", audit[0]);
            assert!(audit[0].contains(r#""reason":"conflict""#), "received: {}", audit[0]);
        }

        #[test]
        fn a_generated_password_needs_no_vault_and_no_dialog() {
            let running = Running::start("write-generate", "", FakeVaultAccount::logged_out(), &[]);
            let rules = PasswordRules { length: 24, ..PasswordRules::default() };
            let Response::GeneratedPassword { password } =
                running.call(&Request::VaultGeneratePassword { rules })
            else {
                panic!("(response): expected a generated password");
            };
            assert_eq!(password.expose().len(), 24);
            assert!(running.dialog.shown().is_empty());
        }
    }
}
