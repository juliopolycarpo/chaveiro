// SPDX-License-Identifier: GPL-3.0-or-later

//! Turning the daemon's answers into text for a terminal.
//!
//! Everything here is a pure function from data to a `String`, so the layout is tested
//! without a daemon or a terminal.

use std::fmt::Write as _;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::offers::VaultOffers;
use chaveiro_platform::autostart::AutostartState;
use chaveiro_platform::local_time::UtcOffsets;
use chaveiro_platform::paths::{Endpoint, System};
use chaveiro_proto::{
    AuditAction, AuditChainBreak, AuditChainProblem, AuditOutcome, AuditRecord, DaemonStatus,
    Problem, SHORT_ITEM_ID_LENGTH, SshKey, SshKeyCertificate, SshKeyCertificateState, SshKeyState,
    VaultItem, VaultItemType, VaultLoginMethod, VaultQuickUnlock, VaultSshKeyCreated, VaultState,
    VaultStatus, VaultWritten, local_time_words, parse_rfc3339_utc, utc_time_words,
};

/// How to decorate the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    /// Whether to use ANSI colors.
    pub color: bool,
}

/// The colors in use. Meaning first: green is fine, yellow wants attention, red was
/// stopped, dim is secondary.
#[derive(Debug, Clone, Copy)]
enum Tone {
    Good,
    Warning,
    Bad,
    Dim,
    Strong,
}

impl Style {
    /// Plain text.
    pub const PLAIN: Self = Self { color: false };

    fn paint(self, tone: Tone, text: &str) -> String {
        if !self.color {
            return text.to_owned();
        }
        let code = match tone {
            Tone::Good => "32",
            Tone::Warning => "33",
            Tone::Bad => "31",
            Tone::Dim => "2",
            Tone::Strong => "1",
        };
        format!("\u{1b}[{code}m{text}\u{1b}[0m")
    }
}

/// A span of time in at most two units: `45s`, `12m`, `3h 12m`, `2d 4h`.
#[must_use]
pub fn human_duration(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / 86_400, seconds % 86_400 / 3600, seconds % 3600 / 60);
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds}s"),
        (0, 0, minutes) => format!("{minutes}m"),
        (0, hours, 0) => format!("{hours}h"),
        (0, hours, minutes) => format!("{hours}h {minutes}m"),
        (days, 0, _) => format!("{days}d"),
        (days, hours, _) => format!("{days}d {hours}h"),
    }
}

/// Lays `rows` out in columns, each as wide as its widest cell, two spaces apart. A cell
/// is its text and the tone to paint it with; the padding is computed on the plain text,
/// so colors do not shift the columns.
fn table(style: Style, rows: &[Vec<(String, Option<Tone>)>]) -> String {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|column| {
            rows.iter()
                .filter_map(|row| row.get(column))
                .map(|(text, _)| text.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for row in rows {
        let last = row.len().saturating_sub(1);
        for (column, (text, tone)) in row.iter().enumerate() {
            let painted = tone.map_or_else(|| text.clone(), |tone| style.paint(tone, text));
            out.push_str(&painted);
            if column < last {
                let width = widths.get(column).copied().unwrap_or(0);
                let padding = width.saturating_sub(text.chars().count()) + 2;
                out.push_str(&" ".repeat(padding));
            }
        }
        out.push('\n');
    }
    out
}

fn problems_section(style: Style, problems: &[Problem]) -> String {
    if problems.is_empty() {
        return String::new();
    }
    let mut out = format!("\n{}\n", style.paint(Tone::Warning, "problems"));
    for problem in problems {
        let _ =
            writeln!(out, "  {}  {}", style.paint(Tone::Strong, &problem.subject), problem.message);
    }
    out
}

/// `chaveiro status`.
#[must_use]
pub fn status(style: Style, status: &DaemonStatus) -> String {
    let mut out = format!(
        "{} {} · pid {} · up {}\n",
        style.paint(Tone::Strong, "chaveiro-agent"),
        status.version,
        status.pid,
        human_duration(status.uptime_seconds),
    );
    let keys = match (status.keys, status.unlocked_keys) {
        (0, _) => "none served".to_owned(),
        (served, 0) => format!("{served} served, all locked"),
        (served, unlocked) => format!("{served} served, {unlocked} unlocked"),
    };
    let prompter = if status.prompter_available {
        status.prompter.clone()
    } else {
        format!(
            "{}  {}",
            status.prompter,
            style.paint(
                Tone::Warning,
                "(no dialog can open: signatures that need an approval are refused; \
                 `chaveiro ssh unlock <key>` asks in this terminal, and a key with \
                 gate = \"none\" then signs unattended)"
            )
        )
    };
    let mut rows = vec![("keys", keys)];
    if let Some(vault) = &status.vault {
        let (state, tone) = vault_state_word(vault);
        let whose = match (VaultOffers::of(vault).kind_name(), &vault.account) {
            // A file is named by its path: its account is only the file's name.
            (Some(kind), _) => format!("{kind} {}", vault.server),
            (None, Some(account)) => format!("{account} at {}", vault.server),
            (None, None) => vault.server.clone(),
        };
        rows.push(("vault", format!("{} · {whose}", style.paint(tone, state))));
    }
    // Where the vault's tokens, API key and quick unlock key are kept: the one thing a
    // person who stores secrets in a keyring asks of the status.
    if let Some(store) = &status.credential_store {
        rows.push(("secrets", store.clone()));
    }
    rows.push(("agent", status.agent_endpoint.clone()));
    if let Some(wsl) = &status.wsl_endpoint {
        rows.push(("wsl", wsl.clone()));
    }
    rows.push(("config", status.config_file.clone()));
    rows.push(("prompter", prompter));
    rows.push(("hardened", hardening(style, &status.hardening)));
    if let Some(readable) = status.helpers_readable {
        rows.push(("helpers", helpers_readable_words(style, readable)));
    }
    for (label, value) in rows {
        let _ = writeln!(out, "  {}  {value}", style.paint(Tone::Dim, &format!("{label:<8}")));
    }
    out.push_str(&problems_section(style, &status.problems));
    out
}

const fn vault_state_word(vault: &VaultStatus) -> (&'static str, Tone) {
    match vault.state {
        // Nobody can log in to a file that is missing: it is not "logged out".
        VaultState::LoggedOut if VaultOffers::of(vault).unavailable() => {
            ("unavailable", Tone::Warning)
        }
        VaultState::LoggedOut => ("logged out", Tone::Warning),
        VaultState::Locked => ("locked", Tone::Dim),
        VaultState::Unlocked => ("unlocked", Tone::Good),
    }
}

fn ssh_keys_of_the_vault(count: u32) -> String {
    match count {
        0 => "no SSH keys".to_owned(),
        1 => "1 SSH key".to_owned(),
        count => format!("{count} SSH keys"),
    }
}

/// `chaveiro vault`.
#[must_use]
pub fn vault_status(style: Style, vault: &VaultStatus) -> String {
    let (state, tone) = vault_state_word(vault);
    let offers = VaultOffers::of(vault);
    let mut rows = vec![("state", style.paint(tone, state))];
    if let Some(source) = offers.source_words() {
        rows.push(("source", source));
    }
    // Only a source with an account has one to show, a login to describe and a sync to
    // report on; a file's account is its name, which the heading carries.
    if offers.login()
        && let Some(account) = &vault.account
    {
        rows.push(("account", account.clone()));
    }
    if offers.login()
        && let Some(method) = vault.login_method
    {
        rows.push(("login", login_method_words(method).to_owned()));
    }
    if let Some(reason) = &vault.reason {
        rows.push(("why", reason.clone()));
    }
    rows.push(("ssh keys", format!("{} served", ssh_keys_of_the_vault(vault.ssh_keys))));
    if offers.sync() {
        if let Some(seconds) = vault.synced_seconds_ago {
            rows.push(("synced", format!("{} ago", human_duration(seconds))));
        }
        if vault.login_required {
            rows.push((
                "sync",
                style.paint(Tone::Warning, "the server wants a new login before it syncs again"),
            ));
        } else if let Some(problem) = &vault.sync_problem {
            // The copy on the device stays usable, so this is a warning and not an error.
            rows.push(("sync", style.paint(Tone::Warning, &format!("failed: {problem}"))));
        }
    }
    // A file is read, not synced, and by the agent itself when it changes.
    if !offers.sync() && !offers.login() {
        if let Some(seconds) = vault.synced_seconds_ago {
            rows.push(("read", format!("{} ago", human_duration(seconds))));
        }
        if let Some(problem) = &vault.sync_problem {
            // What was read before stays usable, so this is a warning and not an error.
            rows.push(("reload", style.paint(Tone::Warning, &format!("failed: {problem}"))));
        }
    }
    for warning in &vault.warnings {
        rows.push(("warning", style.paint(Tone::Warning, &warning.to_string())));
    }
    let mut out = format!("{} {}\n", style.paint(Tone::Strong, "vault"), vault.server);
    for (label, value) in rows {
        let _ = writeln!(out, "  {}  {value}", style.paint(Tone::Dim, &format!("{label:<8}")));
    }
    out
}

/// `chaveiro vault unlock`. `now` says whether this command unlocked it.
#[must_use]
pub fn vault_unlocked(vault: &VaultStatus, now: bool) -> String {
    if !now {
        return "The vault is already unlocked.\n".to_owned();
    }
    let account = vault.account.as_deref().unwrap_or(&vault.server);
    format!("Vault unlocked: {account}, {} at hand.\n", ssh_keys_of_the_vault(vault.ssh_keys))
}

/// `chaveiro vault login`. `now` says whether this command logged in.
#[must_use]
pub fn vault_logged_in(vault: &VaultStatus, now: bool) -> String {
    let account = vault.account.as_deref().unwrap_or(&vault.server);
    match (now, vault.state) {
        (true, _) => format!(
            "Logged in as {account}: the vault is unlocked, {} at hand.\n",
            ssh_keys_of_the_vault(vault.ssh_keys)
        ),
        (false, VaultState::Unlocked) => format!("Already logged in as {account}.\n"),
        (false, VaultState::Locked | VaultState::LoggedOut) => format!(
            "Already logged in as {account}. The vault is locked; `chaveiro vault unlock` opens it.\n"
        ),
    }
}

/// `chaveiro vault quick-unlock [status]`.
#[must_use]
pub fn quick_unlock_status(style: Style, held: &VaultQuickUnlock) -> String {
    let (state, tone) = match (held.enabled, &held.unusable) {
        (false, _) => ("off", Tone::Dim),
        (true, Some(_)) => ("on, unusable", Tone::Warning),
        (true, None) => ("on", Tone::Good),
    };
    let mut rows = vec![("state", style.paint(tone, state))];
    if let Some(reason) = &held.unusable {
        rows.push(("why", reason.clone()));
    }
    if let Some(seconds) = held.expires_in_seconds {
        rows.push((
            "expires",
            format!("in {}; then it is off until turned on", human_duration(seconds)),
        ));
    }
    if held.needs_password_first {
        rows.push(("password", "needed once since the agent started".to_owned()));
    }
    rows.push(("max age", human_duration(held.max_age_seconds)));
    match &held.unavailable {
        Some(reason) => rows.push(("here", style.paint(Tone::Warning, reason))),
        None => rows.push(("here", "Windows Hello is ready".to_owned())),
    }
    let mut out = format!("{}\n", style.paint(Tone::Strong, "quick unlock"));
    for (label, value) in rows {
        let _ = writeln!(out, "  {}  {value}", style.paint(Tone::Dim, &format!("{label:<8}")));
    }
    out
}

/// `chaveiro vault quick-unlock enable`, once the agent turned it on.
#[must_use]
pub fn quick_unlock_enabled(held: &VaultQuickUnlock) -> String {
    format!(
        "Quick unlock is on: the vault unlocks with Windows Hello. It turns off in {}; turn it \
         on again with the master password.\n",
        human_duration(held.expires_in_seconds.unwrap_or(held.max_age_seconds))
    )
}

/// `chaveiro vault quick-unlock disable`.
#[must_use]
pub fn quick_unlock_disabled() -> String {
    "Quick unlock is off and its Windows Hello key is deleted.\n".to_owned()
}

/// `chaveiro vault sync`.
#[must_use]
pub fn vault_synced(vault: &VaultStatus) -> String {
    format!("Vault synced: {} at hand.\n", ssh_keys_of_the_vault(vault.ssh_keys))
}

/// What a write did, for [`vault_written`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// `vault add`, of the kind of item named.
    Created(&'static str),
    /// `vault edit`.
    Edited,
    /// `vault rm`.
    Trashed,
    /// `vault restore`.
    Restored,
}

/// `chaveiro vault add`, `edit`, `rm` and `restore`. `generated` when the password was
/// made here: it is not printed, and `vault get` reads it back.
#[must_use]
pub fn vault_written(written: Written, answer: &VaultWritten, generated: bool) -> String {
    let short_id: String = answer.item_id.chars().take(SHORT_ITEM_ID_LENGTH).collect();
    let item = &answer.item;
    let mut text = match written {
        Written::Created(kind) => format!("Saved the new {kind} {item} ({short_id})."),
        Written::Edited => format!("Saved the changes to {item} ({short_id})."),
        Written::Trashed => format!(
            "Moved {item} ({short_id}) to the trash; `chaveiro vault restore {short_id}` brings \
             it back."
        ),
        Written::Restored => format!("Brought {item} ({short_id}) back from the trash."),
    };
    match (generated, &answer.sync_problem) {
        (true, None) => text.push_str(&format!(
            " Its password was generated: `chaveiro vault get {short_id}` prints it."
        )),
        // `vault get` reads this device's copy, which does not hold the password yet.
        (true, Some(_)) => text.push_str(&format!(
            " Its password was generated: run `chaveiro vault sync`, then `chaveiro vault get \
             {short_id}` prints it."
        )),
        (false, _) => {}
    }
    text.push('\n');
    if let Some(problem) = &answer.sync_problem {
        text.push_str(&format!(
            "The server has it, but this device does not show it yet: {problem}. \
             `chaveiro vault sync` brings it.\n"
        ));
    }
    text
}

/// `chaveiro ssh new` and `ssh import`: what was saved, then the public key alone on the
/// last line, ready for an authorized_keys file.
#[must_use]
pub fn ssh_key_created(answer: &VaultSshKeyCreated) -> String {
    let short_id: String = answer.item_id.chars().take(SHORT_ITEM_ID_LENGTH).collect();
    let VaultSshKeyCreated { item, algorithm, fingerprint, .. } = answer;
    let mut text = format!("Saved the new {algorithm} key {item} ({short_id}), {fingerprint}.\n");
    match (&answer.sync_problem, answer.served) {
        (_, true) => text.push_str("The agent serves it now. Its public key:\n"),
        // The agent serves what this device's copy holds, which lacks the key yet.
        (Some(problem), false) => text.push_str(&format!(
            "The server has it, but this device does not show it yet: {problem}. \
             `chaveiro vault sync` brings it, and the agent serves it then. Its public key:\n"
        )),
        (None, false) => text.push_str(&format!(
            "The agent does not serve it: {}. Its public key:\n",
            answer.not_served.as_deref().unwrap_or("`chaveiro status` says why")
        )),
    }
    text.push_str(&answer.public_key);
    text.push('\n');
    text
}

/// `chaveiro vault logout`.
#[must_use]
pub fn vault_logged_out() -> String {
    "Logged out: the account's offline copy, session and API key are off this device.\n".to_owned()
}

/// How the session was opened, as `vault status` says it.
const fn login_method_words(method: VaultLoginMethod) -> &'static str {
    match method {
        VaultLoginMethod::Password => "email and master password",
        VaultLoginMethod::ApiKey => "personal API key, kept to renew the session",
        // A newer agent's method: this chaveiro has no words for it.
        VaultLoginMethod::Other => "another method",
    }
}

/// `chaveiro gui`. `already` when the window was open and was asked to come forward.
#[must_use]
pub fn window_opened(already: bool) -> String {
    if already {
        "The window is open already; the agent brought it forward.\n".to_owned()
    } else {
        "The agent opened its window.\n".to_owned()
    }
}

/// `chaveiro vault lock`.
#[must_use]
pub fn vault_locked(vault: &VaultStatus) -> String {
    match vault.state {
        VaultState::LoggedOut if VaultOffers::of(vault).unavailable() => {
            "The vault is unavailable: there is nothing to lock.\n".to_owned()
        }
        VaultState::LoggedOut => "No account is logged in: there is nothing to lock.\n".to_owned(),
        VaultState::Locked | VaultState::Unlocked => "The vault is locked.\n".to_owned(),
    }
}

/// A vault item's kind, in a word or two.
const fn item_type_words(item_type: VaultItemType) -> &'static str {
    match item_type {
        VaultItemType::Login => "login",
        VaultItemType::SecureNote => "note",
        VaultItemType::Card => "card",
        VaultItemType::Identity => "identity",
        VaultItemType::SshKey => "ssh key",
        VaultItemType::BankAccount => "bank account",
        VaultItemType::DriversLicense => "licence",
        VaultItemType::Passport => "passport",
        VaultItemType::Other => "other",
    }
}

/// `chaveiro vault list [<search>]`. The id is cut to the length `vault get` still takes.
#[must_use]
pub fn vault_items(style: Style, items: &[VaultItem], search: Option<&str>) -> String {
    if items.is_empty() {
        return match search {
            Some(search) => format!("No item of the vault matches \"{search}\".\n"),
            None => "The vault has no items.\n".to_owned(),
        };
    }
    items_table(style, items)
}

/// `chaveiro vault list --trash [<search>]`: as [`vault_items`], for the items in the
/// trash.
#[must_use]
pub fn trashed_items(style: Style, items: &[VaultItem], search: Option<&str>) -> String {
    if items.is_empty() {
        return match search {
            Some(search) => format!("No item in the trash matches \"{search}\".\n"),
            None => "The trash is empty.\n".to_owned(),
        };
    }
    items_table(style, items)
}

/// The table of `items`, with the id cut to the length `vault get` still takes.
fn items_table(style: Style, items: &[VaultItem]) -> String {
    let header = ["NAME", "TYPE", "SUBTITLE", "ID"];
    let mut rows =
        vec![header.iter().map(|title| ((*title).to_owned(), Some(Tone::Dim))).collect()];
    for item in items {
        let short_id: String = item.id.chars().take(SHORT_ITEM_ID_LENGTH).collect();
        rows.push(vec![
            (item.name.clone(), Some(Tone::Strong)),
            (item_type_words(item.item_type).to_owned(), None),
            (item.subtitle.clone().unwrap_or_default(), None),
            (short_id, Some(Tone::Dim)),
        ]);
    }
    table(style, &rows)
}

/// How much of the daemon's self-protection is in effect. The names are in `--json`.
fn hardening(style: Style, measures: &[String]) -> String {
    match measures.len() {
        0 => style.paint(Tone::Warning, "no (other programs of yours can read the agent's memory)"),
        1 => "1 measure in effect".to_owned(),
        count => format!("{count} measures in effect"),
    }
}

/// Whether the dialog and window programs can be read by the user's programs, which on Linux
/// decides whether they can be attached to before they harden themselves. The default
/// install is readable, so that is information, not a warning.
fn helpers_readable_words(style: Style, readable: bool) -> String {
    if readable {
        "readable by your programs (open to attach to until they harden themselves)".to_owned()
    } else {
        style.paint(Tone::Good, "not readable by your programs (started non-dumpable)")
    }
}

/// `chaveiro ssh keys`.
#[must_use]
pub fn keys_table(style: Style, keys: &[SshKey]) -> String {
    if keys.is_empty() {
        return no_keys_served(&NoKeys::NothingConfigured);
    }
    // The column exists only when some key has a certificate, so a setup without any reads as
    // it always did.
    let with_certificates = keys.iter().any(|key| key.certificate.is_some());
    let mut header = vec!["NAME", "TYPE", "STATE", "GATE", "RETAIN", "ORIGINS"];
    if with_certificates {
        header.push("CERTIFICATE");
    }
    let mut rows =
        vec![header.iter().map(|title| ((*title).to_owned(), Some(Tone::Dim))).collect()];
    for key in keys {
        let (state, tone) = match key.state {
            // Nothing locks a key file without a passphrase: the agent just has not read it.
            SshKeyState::Locked if key.passphrase == Some(false) => {
                ("no passphrase".to_owned(), Tone::Dim)
            }
            SshKeyState::Locked => ("locked".to_owned(), Tone::Dim),
            SshKeyState::Unlocked { remaining_seconds: Some(seconds) } => {
                (format!("unlocked {}", human_duration(seconds)), Tone::Good)
            }
            SshKeyState::Unlocked { remaining_seconds: None } => {
                ("unlocked".to_owned(), Tone::Good)
            }
        };
        let mut row = vec![
            (key.name.clone(), Some(Tone::Strong)),
            (key.algorithm.clone(), None),
            (state, Some(tone)),
            (key.policy.gate.clone(), None),
            (key.policy.retain.clone(), None),
            (key.policy.origins.join(", "), None),
        ];
        if with_certificates {
            row.push(certificate_cell(key.certificate.as_ref()));
        }
        rows.push(row);
    }
    table(style, &rows)
}

/// What the CERTIFICATE column says of a key: who it is for and until when, or why the
/// daemon does not offer it. A dash for a key without one.
fn certificate_cell(certificate: Option<&SshKeyCertificate>) -> (String, Option<Tone>) {
    let Some(certificate) = certificate else {
        return ("-".to_owned(), Some(Tone::Dim));
    };
    let Some(details) = &certificate.details else {
        return ("unusable".to_owned(), Some(Tone::Warning));
    };
    let who = if details.principals.is_empty() {
        "any user".to_owned()
    } else {
        details.principals.join(",")
    };
    let end = |until: Option<u64>| until.map_or_else(|| "no end".to_owned(), utc_time_words);
    match certificate.state {
        SshKeyCertificateState::Offered => {
            (format!("{who} until {}", end(details.valid_before)), Some(Tone::Good))
        }
        SshKeyCertificateState::Expired => {
            (format!("{who} expired {}", end(details.valid_before)), Some(Tone::Warning))
        }
        SshKeyCertificateState::NotYetValid => {
            (format!("{who} from {}", utc_time_words(details.valid_after)), Some(Tone::Warning))
        }
        // `Unusable`, and a state of a daemon newer than this client.
        _ => ("unusable".to_owned(), Some(Tone::Warning)),
    }
}

/// Why `chaveiro ssh keys` has no key to list, as far as the agent says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoKeys {
    /// Nothing is configured: add a key.
    NothingConfigured,
    /// This many configured keys failed to load, which adding one more does not fix.
    Failed(usize),
    /// The vault is configured and locked: its keys appear once it is unlocked.
    VaultLocked,
    /// The vault is configured and nobody is logged in to it.
    VaultLoggedOut,
    /// The vault is a file the agent cannot read: there is nobody to log in to.
    VaultUnavailable,
}

/// `chaveiro ssh keys` when no key is served.
#[must_use]
pub fn no_keys_served(why: &NoKeys) -> String {
    match why {
        NoKeys::NothingConfigured => "No SSH keys are served. Add one to the configuration \
              file as [keys.<name>] with a path, then run `chaveiro reload`. `chaveiro \
              status` shows where the file is.\n"
            .to_owned(),
        NoKeys::Failed(1) => "No SSH keys are served: the agent reported 1 problem loading the \
              configured keys. `chaveiro status` shows it.\n"
            .to_owned(),
        NoKeys::Failed(problems) => format!(
            "No SSH keys are served: the agent reported {problems} problems loading the \
             configured keys. `chaveiro status` shows them.\n"
        ),
        NoKeys::VaultLocked => "No SSH keys are served yet: the vault is locked, and its keys \
              appear once it is unlocked. Run `chaveiro vault unlock`.\n"
            .to_owned(),
        NoKeys::VaultLoggedOut => "No SSH keys are served yet: nobody is logged in to the \
              vault, and its keys appear after a login. Run `chaveiro vault login`.\n"
            .to_owned(),
        NoKeys::VaultUnavailable => "No SSH keys are served yet: the vault is unavailable, and \
              its keys appear once the agent can read it. `chaveiro vault` says why.\n"
            .to_owned(),
    }
}

/// `chaveiro ssh keys --public`: one `authorized_keys` line per key.
#[must_use]
pub fn public_keys(keys: &[SshKey]) -> String {
    keys.iter().map(|key| format!("{}\n", key.public_key)).collect()
}

const fn outcome_word(outcome: AuditOutcome) -> (&'static str, Tone) {
    let tone = match outcome {
        AuditOutcome::Allowed => Tone::Good,
        AuditOutcome::Denied | AuditOutcome::Refused => Tone::Bad,
        // Written by a newer agent: not known to be good or bad.
        AuditOutcome::Failed | AuditOutcome::Unknown => Tone::Warning,
    };
    (outcome.as_str(), tone)
}

/// `2026-12-07T17:09:14.123Z` in local time with the offset of that instant, without the
/// year and the fraction, which say little in a list of recent entries:
/// `12-07 14:09:14 UTC-03:00`. Without an offset it is the UTC time, `12-07 17:09:14 UTC`.
/// Anything that does not read as a log timestamp is shown as it is.
fn short_time(time: &str, offsets: &dyn UtcOffsets) -> String {
    let Some(unix_seconds) = parse_rfc3339_utc(time)
        .and_then(|instant| instant.duration_since(UNIX_EPOCH).ok())
        .map(|since_epoch| since_epoch.as_secs())
    else {
        return time.to_owned();
    };
    let words = match offsets.utc_offset_at(unix_seconds) {
        Some(offset) => local_time_words(unix_seconds, offset),
        None => utc_time_words(unix_seconds),
    };
    words.get(5..).unwrap_or(&words).to_owned()
}

/// `chaveiro log`: one line per record, oldest first. Times are local, each with the offset
/// from UTC it was written under, so that a change to summer time does not reorder them.
#[must_use]
pub fn audit_table(style: Style, records: &[AuditRecord], offsets: &dyn UtcOffsets) -> String {
    if records.is_empty() {
        return "The audit log is empty.\n".to_owned();
    }
    let header = ["TIME", "RESULT", "WHAT", "KEY", "FOR", "FROM", "HOW", "BY"];
    let mut rows =
        vec![header.iter().map(|title| ((*title).to_owned(), Some(Tone::Dim))).collect()];
    for record in records {
        let event = &record.event;
        let (outcome, tone) = outcome_word(event.outcome);
        let purpose = match (&event.purpose, &event.host) {
            (Some(purpose), Some(host)) => format!("{purpose} at {host}"),
            (Some(purpose), None) => purpose.clone(),
            (None, Some(host)) => host.clone(),
            (None, None) => "-".to_owned(),
        };
        // An allowed use shows how it was approved; anything else shows why not.
        let how = event.reason.clone().or_else(|| event.approval.clone());
        let by =
            event.process.as_ref().map(|process| format!("{} ({})", process.name, process.pid));
        let dash = || "-".to_owned();
        rows.push(vec![
            (short_time(&record.time, offsets), Some(Tone::Dim)),
            (outcome.to_owned(), Some(tone)),
            (event.action.as_str().to_owned(), None),
            (event.subject.clone().unwrap_or_else(dash), Some(Tone::Strong)),
            (purpose, None),
            (event.origin.clone().unwrap_or_else(dash), None),
            (how.unwrap_or_else(dash), None),
            (by.unwrap_or_else(dash), Some(Tone::Dim)),
        ]);
    }
    let mut out = table(style, &rows);
    let refused_for_want_of_a_dialog = records.iter().any(|record| {
        record.event.action == AuditAction::Sign
            && record.event.outcome == AuditOutcome::Refused
            && record.event.reason.as_deref() == Some("no-prompter")
    });
    if refused_for_want_of_a_dialog {
        out.push_str(&style.paint(
            Tone::Dim,
            "\nno-prompter: no dialog could open. `chaveiro ssh unlock <key>` asks for the \
             passphrase in a terminal; a key with gate = \"none\" then signs unattended.\n",
        ));
    }
    out
}

/// `chaveiro log --json`: the records as JSON Lines, the format of the log file.
#[must_use]
pub fn audit_json_lines(records: &[AuditRecord]) -> String {
    records
        .iter()
        .filter_map(|record| serde_json::to_string(record).ok())
        .map(|line| line + "\n")
        .collect()
}

/// How much of a hash the report shows: enough to find it in the system log, which has it
/// whole, without a line of 64 digits.
const SHOWN_HASH_DIGITS: usize = 16;

fn shown_hash(hash: &str) -> String {
    match hash.get(..SHOWN_HASH_DIGITS) {
        Some(start) if hash.len() > SHOWN_HASH_DIGITS => format!("{start}..."),
        _ => hash.to_owned(),
    }
}

/// What `chaveiro log` says when the hash chain of the audit log breaks: one paragraph per
/// place, naming the file and the line and the hash each side expected. Empty when the chain
/// holds.
#[must_use]
pub fn audit_chain_report(style: Style, breaks: &[AuditChainBreak]) -> String {
    if breaks.is_empty() {
        return String::new();
    }
    let places = match breaks.len() {
        1 => "1 place".to_owned(),
        count => format!("{count} places"),
    };
    let mut out = style.paint(
        Tone::Bad,
        &format!(
            "The audit log was changed after it was written: its hash chain breaks in {places}.\n"
        ),
    );
    for found in breaks {
        let at = match found.line {
            Some(line) => format!("{} line {line}", found.file),
            None => format!("{} end", found.file),
        };
        let expected = shown_hash(&found.expected);
        let seen = found.found.as_deref().map_or_else(|| "none".to_owned(), shown_hash);
        let what = match found.problem {
            AuditChainProblem::Mismatch => format!(
                "expected the hash of the line before it to be {expected} | received: {seen} \
                 (the line before it was edited, or lines between them were removed)"
            ),
            AuditChainProblem::Missing => format!(
                "expected the hash of the line before it to be {expected} | received: no hash \
                 (cut out: the lines before it carry one)"
            ),
            AuditChainProblem::Tail => format!(
                "expected the newest line to hash to {expected}, the one the agent wrote last | \
                 received: {seen} (lines were cut off the end of the log, or it was replaced)"
            ),
            AuditChainProblem::Unknown => format!(
                "expected {expected} | received: {seen} (a newer agent reports a problem this \
                 chaveiro does not know)"
            ),
        };
        out.push_str(&format!("  {at}: {what}\n"));
    }
    out
}

/// `chaveiro ssh lock`.
#[must_use]
pub fn locked(key: Option<&str>, locked: u32) -> String {
    match (key, locked) {
        (Some(key), 0) => format!("{key} was already locked.\n"),
        (Some(key), _) => format!("Locked {key}.\n"),
        (None, 0) => "No key was unlocked.\n".to_owned(),
        (None, 1) => "Locked 1 key.\n".to_owned(),
        (None, locked) => format!("Locked {locked} keys.\n"),
    }
}

/// `chaveiro ssh unlock`.
#[must_use]
pub fn ssh_unlocked(key: &str, already: bool, remaining_seconds: Option<u64>) -> String {
    match (already, remaining_seconds) {
        (true, Some(seconds)) => {
            format!("{key} was already unlocked, for {} more.\n", human_duration(seconds))
        }
        (true, None) => format!("{key} was already unlocked, until it is locked.\n"),
        (false, Some(0)) => format!(
            "The passphrase of {key} was right, but the dialog chose to keep it for no time: \
             it is locked again.\n"
        ),
        (false, Some(seconds)) => {
            format!("Unlocked {key} for {}.\n", human_duration(seconds))
        }
        (false, None) => format!("Unlocked {key} until it is locked.\n"),
    }
}

/// `chaveiro reload`.
#[must_use]
pub fn reloaded(style: Style, keys: u32, problems: &[Problem]) -> String {
    let served = match keys {
        0 => "no keys".to_owned(),
        1 => "1 key".to_owned(),
        keys => format!("{keys} keys"),
    };
    format!("Configuration reloaded: {served} served.\n{}", problems_section(style, problems))
}

/// `chaveiro autostart`: whether the agent starts at login. `agent` is the agent beside
/// this command, when there is one, so a registration of another program is pointed out.
#[must_use]
pub fn autostart_status(state: &AutostartState, agent: Option<&Path>) -> String {
    match (state, agent) {
        (AutostartState::NotRegistered, _) => {
            "The agent does not start at login. Enable it with `chaveiro autostart enable`.\n"
                .to_owned()
        }
        (AutostartState::Registered { program }, Some(agent)) if program != agent => format!(
            "The agent starts at login from {}, not from {}.\nRun `chaveiro autostart enable` to start this one instead.\n",
            program.display(),
            agent.display(),
        ),
        (AutostartState::Registered { program }, _) => {
            format!("The agent starts at login ({}).\n", program.display())
        }
    }
}

/// `chaveiro autostart enable`. `running` says whether the agent answered afterwards.
#[must_use]
pub fn autostart_enabled(running: bool) -> String {
    if running {
        "The agent starts at login, and is running now.\n".to_owned()
    } else {
        "The agent starts at login, but it has not answered yet. `chaveiro status` shows whether it started.\n"
            .to_owned()
    }
}

/// `chaveiro autostart enable` with no login session to start the agent in now, such as
/// macOS over SSH while nobody is logged in at the screen.
#[must_use]
pub fn autostart_enabled_at_next_login() -> String {
    "The agent is registered and starts at your next login. There is no login session to start it in now.\n"
        .to_owned()
}

/// `chaveiro autostart disable`. `was_registered` says whether anything was removed.
#[must_use]
pub fn autostart_disabled(was_registered: bool) -> String {
    if was_registered {
        "The agent no longer starts at login. A running agent keeps running until `chaveiro stop`.\n"
            .to_owned()
    } else {
        "The agent did not start at login; nothing changed.\n".to_owned()
    }
}

/// The variable that moves the agent's endpoints on `system`: the pipe prefix on Windows,
/// the runtime directory elsewhere.
#[must_use]
pub const fn endpoint_variable(system: System) -> &'static str {
    match system {
        System::Windows => "CHAVEIRO_PIPE_PREFIX",
        System::Linux | System::MacOs => "CHAVEIRO_RUNTIME_DIR",
    }
}

/// What a command says when nothing listens on `control`: how to start the agent, where
/// it wrote why it stopped, and how to check its configuration without starting it.
/// `endpoint_override` is the name and value of [`endpoint_variable`] when this shell
/// sets it, which moves the endpoint this command looks at away from the default one.
#[must_use]
pub fn agent_not_running(
    system: System,
    control: &Endpoint,
    log_file: &Path,
    endpoint_override: Option<(&str, &str)>,
) -> String {
    let mut out = format!("the agent is not running (nothing listens on {control}).\n");
    out.push_str("Start it with `chaveiro-agent`");
    if system == System::Linux {
        out.push_str(
            ", or with `systemctl --user start chaveiro-agent` once `chaveiro autostart enable` \
             has installed its service",
        );
    }
    out.push_str(".\n");
    let _ = write!(out, "If it stops at once, its errors are in {}", log_file.display());
    if system == System::Linux {
        out.push_str(" and in `journalctl --user -u chaveiro-agent`");
    }
    out.push_str(". `chaveiro-agent --check` validates the configuration without starting it.");
    if let Some((name, value)) = endpoint_override {
        let _ = write!(
            out,
            "\n{name} is set in this shell ({value}), so this looked for the agent started with \
             it. Unset it to reach an agent started without."
        );
    }
    out
}

/// `chaveiro ssh setup`: how to point `ssh` at `agent`.
#[must_use]
pub fn ssh_setup(style: Style, agent: &Endpoint) -> String {
    let identity_agent = agent.identity_agent();
    let mut out = format!(
        "{}\n\n    Host *\n        IdentityAgent {identity_agent}\n\n",
        style.paint(Tone::Strong, "Add to ~/.ssh/config, above any other Host block:"),
    );
    // `ssh-add` and every program built on its library read SSH_AUTH_SOCK alone: for
    // them IdentityAgent does not exist, and `ssh-add -l` lists another agent's keys.
    let environment = style.paint(
        Tone::Strong,
        "ssh-add and other programs that only read the environment ignore IdentityAgent. For them:",
    );
    match agent {
        Endpoint::UnixSocket(path) => {
            let _ = write!(out, "{environment}\n\n    export SSH_AUTH_SOCK={}\n", path.display());
        }
        Endpoint::NamedPipe(name) => {
            let _ = write!(
                out,
                "{environment}\n\n    setx SSH_AUTH_SOCK \\\\.\\pipe\\{name}\n\nsetx only reaches terminals opened after it: open a new one.\n\n{}\n\n    git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe\n    git config --global gpg.ssh.program C:/Windows/System32/OpenSSH/ssh-keygen.exe\n",
                // Two settings: git signs commits with ssh-keygen, which the first one
                // does not cover.
                style.paint(
                    Tone::Strong,
                    "Git for Windows ships its own ssh and ssh-keygen, which cannot open a pipe. Make git use the Windows ones:"
                ),
            );
        }
    }
    // `user.signingkey` takes the public key itself, which `ssh-keygen -Y sign` hands to
    // the agent. The key is the user's to pick, so the command that lists them is named
    // instead of one filled in: this command needs no agent to run.
    let _ = write!(
        out,
        "\n{}\n\n    git config --global gpg.format ssh\n    git config --global user.signingkey \"key::ssh-ed25519 AAAA...\"\n\nwith one line of `chaveiro ssh keys --public` instead of the example. `git commit -S` then signs with the agent.\n",
        style.paint(Tone::Strong, "To sign git commits with a key the agent serves:"),
    );
    out.push_str("\nThen, with SSH_AUTH_SOCK set, `ssh-add -l` lists the keys the agent serves.\n");
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chaveiro_proto::{
        AuditEvent, AuditProcess, ProblemKind, SshKeyCertificateDetails, SshKeyPolicy,
        SshKeySource, VaultWarning,
    };

    use super::*;

    fn key(name: &str, algorithm: &str, state: SshKeyState, origins: &[&str]) -> SshKey {
        SshKey {
            name: name.into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: algorithm.into(),
            public_key: format!("ssh-ed25519 AAAA {name}"),
            source: SshKeySource::File,
            state,
            passphrase: Some(true),
            policy: SshKeyPolicy {
                gate: "confirm".into(),
                retain: "8h".into(),
                max_retain: "session".into(),
                relock_on: Vec::new(),
                origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
                gui_only: false,
                burst: true,
            },
            policy_edit: None,
            certificate: None,
        }
    }

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            version: "0.1.0".into(),
            pid: 4242,
            started: "2026-12-07T09:12:00.000Z".into(),
            uptime_seconds: 11_520,
            config_file: "/home/ana/.config/chaveiro/config.toml".into(),
            agent_endpoint: "/run/user/1000/chaveiro/agent.sock".into(),
            identity_agent: "/run/user/1000/chaveiro/agent.sock".into(),
            wsl_endpoint: None,
            prompter: "/usr/bin/chaveiro-prompt".into(),
            prompter_available: true,
            keys: 2,
            unlocked_keys: 1,
            hardening: vec!["not_dumpable".into(), "core_size_zeroed".into()],
            helpers_readable: None,
            vault: None,
            credential_store: None,
            problems: Vec::new(),
            capabilities: None,
        }
    }

    fn sample_vault(state: VaultState) -> VaultStatus {
        VaultStatus {
            server: "https://vault.example.com".into(),
            kind: chaveiro_proto::VaultKind::Bitwarden,
            supports: chaveiro_proto::VaultSupport::default(),
            state,
            account: (state != VaultState::LoggedOut).then(|| "ana@example.com".into()),
            login_required: false,
            reason: None,
            ssh_keys: 2,
            synced_seconds_ago: None,
            sync_problem: None,
            configured_email: None,
            cli_gate: None,
            clipboard_clear_seconds: None,
            login_method: None,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn vault_status_shows_each_warning_on_a_line_of_its_own() {
        let warned = VaultStatus {
            warnings: vec![
                VaultWarning::KdfBelowRecommended { iterations: 5000 },
                VaultWarning::KdfChanged,
            ],
            ..sample_vault(VaultState::Unlocked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &warned),
            "vault https://vault.example.com\n\
             \x20 state     unlocked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  2 SSH keys served\n\
             \x20 warning   the master password is stretched with PBKDF2 at 5000 iterations, \
             fewer than recommended; raise them in the web vault's security settings\n\
             \x20 warning   the server's key derivation settings changed, and this device now \
             uses them\n"
        );
    }

    #[test]
    fn status_has_a_line_for_the_vault_when_there_is_one() {
        let with = |state| DaemonStatus { vault: Some(sample_vault(state)), ..sample_status() };
        let unlocked = status(Style::PLAIN, &with(VaultState::Unlocked));
        assert!(
            unlocked.contains(
                "  keys      2 served, 1 unlocked\n  vault     unlocked · ana@example.com at https://vault.example.com\n  agent  "
            ),
            "received:\n{unlocked}"
        );
        let logged_out = status(Style::PLAIN, &with(VaultState::LoggedOut));
        assert!(
            logged_out.contains("  vault     logged out · https://vault.example.com\n"),
            "received:\n{logged_out}"
        );
    }

    /// A KeePass database the daemon opened: read only, with a name for an account.
    fn sample_database(state: VaultState) -> VaultStatus {
        VaultStatus {
            server: "~/work.kdbx".into(),
            kind: chaveiro_proto::VaultKind::Keepass,
            supports: chaveiro_proto::VaultSupport {
                login: false,
                sync: false,
                write: false,
                quick_unlock: false,
            },
            account: (state != VaultState::LoggedOut).then(|| "work.kdbx".into()),
            reason: (state == VaultState::LoggedOut).then(|| "the file does not exist".into()),
            ..sample_vault(state)
        }
    }

    #[test]
    fn vault_status_names_a_database_by_its_path_and_says_when_it_was_read() {
        // Whatever an odd daemon sends about a login, a source without one shows none; the
        // age and the problem are the file's.
        let odd = VaultStatus {
            login_method: Some(VaultLoginMethod::Password),
            synced_seconds_ago: Some(60),
            login_required: true,
            sync_problem: Some("offline".into()),
            warnings: vec![VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() }],
            ..sample_database(VaultState::Unlocked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &odd),
            "vault ~/work.kdbx\n\
             \x20 state     unlocked\n\
             \x20 source    KeePass database, read only\n\
             \x20 ssh keys  2 SSH keys served\n\
             \x20 read      1m ago\n\
             \x20 reload    failed: offline\n\
             \x20 warning   the database's key is derived with AES-KDF with 60000 rounds, weaker \
             than recommended; raise it in the database's security settings with your KeePass \
             client\n"
        );
    }

    #[test]
    fn a_database_that_cannot_be_read_is_unavailable_with_its_reason_not_logged_out() {
        assert_eq!(
            vault_status(Style::PLAIN, &sample_database(VaultState::LoggedOut)),
            "vault ~/work.kdbx\n\
             \x20 state     unavailable\n\
             \x20 source    KeePass database, read only\n\
             \x20 why       the file does not exist\n\
             \x20 ssh keys  2 SSH keys served\n"
        );
        let with = |vault| DaemonStatus { vault: Some(vault), ..sample_status() };
        let line = |vault| status(Style::PLAIN, &with(vault));
        let missing = line(sample_database(VaultState::LoggedOut));
        assert!(
            missing.contains("  vault     unavailable · KeePass database ~/work.kdbx\n"),
            "(status, missing file): expected unavailable and the source | received:\n{missing}"
        );
        let locked = line(sample_database(VaultState::Locked));
        assert!(
            locked.contains("  vault     locked · KeePass database ~/work.kdbx\n"),
            "(status, locked file): expected the source, not an account | received:\n{locked}"
        );
        assert_eq!(
            vault_locked(&sample_database(VaultState::LoggedOut)),
            "The vault is unavailable: there is nothing to lock.\n"
        );
    }

    #[test]
    fn no_keys_from_a_vault_that_cannot_be_read_do_not_point_at_a_login() {
        let text = no_keys_served(&NoKeys::VaultUnavailable);
        assert!(
            text.contains("the vault is unavailable") && !text.contains("login"),
            "(no keys, unavailable vault): expected no login hint | received: {text}"
        );
    }

    #[test]
    fn vault_status_says_how_the_session_was_opened_when_the_agent_tells() {
        let by_key = VaultStatus {
            login_method: Some(VaultLoginMethod::ApiKey),
            ..sample_vault(VaultState::Locked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &by_key),
            "vault https://vault.example.com\n\
             \x20 state     locked\n\
             \x20 account   ana@example.com\n\
             \x20 login     personal API key, kept to renew the session\n\
             \x20 ssh keys  2 SSH keys served\n"
        );
        for (method, words) in [
            (VaultLoginMethod::Password, "email and master password"),
            (VaultLoginMethod::Other, "another method"),
        ] {
            let vault =
                VaultStatus { login_method: Some(method), ..sample_vault(VaultState::Locked) };
            let shown = vault_status(Style::PLAIN, &vault);
            assert!(shown.contains(&format!("login     {words}\n")), "{method:?}: {shown}");
        }
    }

    #[test]
    fn vault_status_shows_what_it_takes_to_use_it() {
        assert_eq!(
            vault_status(Style::PLAIN, &sample_vault(VaultState::Locked)),
            "vault https://vault.example.com\n\
             \x20 state     locked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  2 SSH keys served\n"
        );
        let stale =
            VaultStatus { login_required: true, ssh_keys: 1, ..sample_vault(VaultState::Unlocked) };
        assert_eq!(
            vault_status(Style::PLAIN, &stale),
            "vault https://vault.example.com\n\
             \x20 state     unlocked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  1 SSH key served\n\
             \x20 sync      the server wants a new login before it syncs again\n"
        );
        // A sync that failed leaves the copy usable, and says how old it is.
        let offline = VaultStatus {
            synced_seconds_ago: Some(2 * 3600 + 5 * 60),
            sync_problem: Some("(server): expected an answer | received: none".into()),
            ..sample_vault(VaultState::Unlocked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &offline),
            "vault https://vault.example.com\n\
             \x20 state     unlocked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  2 SSH keys served\n\
             \x20 synced    2h 5m ago\n\
             \x20 sync      failed: (server): expected an answer | received: none\n"
        );
        // The login that is due says more than the failure it caused.
        let both = VaultStatus { login_required: true, ..offline };
        assert!(vault_status(Style::PLAIN, &both).ends_with(
            "synced    2h 5m ago\n  sync      the server wants a new login before it syncs again\n"
        ));
        let ended = VaultStatus {
            reason: Some("the server ended the session".into()),
            ssh_keys: 0,
            ..sample_vault(VaultState::LoggedOut)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &ended),
            "vault https://vault.example.com\n\
             \x20 state     logged out\n\
             \x20 why       the server ended the session\n\
             \x20 ssh keys  no SSH keys served\n"
        );
    }

    #[test]
    fn vault_changes_say_what_happened() {
        let unlocked = sample_vault(VaultState::Unlocked);
        assert_eq!(
            vault_unlocked(&unlocked, true),
            "Vault unlocked: ana@example.com, 2 SSH keys at hand.\n"
        );
        assert_eq!(vault_unlocked(&unlocked, false), "The vault is already unlocked.\n");
        assert_eq!(vault_locked(&sample_vault(VaultState::Locked)), "The vault is locked.\n");
        assert_eq!(
            vault_locked(&sample_vault(VaultState::LoggedOut)),
            "No account is logged in: there is nothing to lock.\n"
        );
        assert_eq!(
            vault_logged_in(&unlocked, true),
            "Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.\n"
        );
        assert_eq!(vault_logged_in(&unlocked, false), "Already logged in as ana@example.com.\n");
        assert_eq!(
            vault_logged_in(&sample_vault(VaultState::Locked), false),
            "Already logged in as ana@example.com. The vault is locked; `chaveiro vault unlock` opens it.\n"
        );
        assert_eq!(
            vault_logged_out(),
            "Logged out: the account's offline copy, session and API key are off this device.\n"
        );
        assert_eq!(vault_synced(&unlocked), "Vault synced: 2 SSH keys at hand.\n");
    }

    #[test]
    fn vault_items_are_listed_in_columns_with_a_short_id() {
        let items = [
            VaultItem {
                id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
                name: "GitHub".into(),
                item_type: VaultItemType::Login,
                subtitle: Some("ana".into()),
                uris: vec!["https://github.com".into()],
                favorite: true,
                folder: Some("Work".into()),
                filled_fields: None,
                custom_fields: None,
                edit_refusal: None,
                trash_refusal: None,
                card: None,
                identity: None,
            },
            VaultItem {
                id: "7f1e2d3c-0000-4000-8000-000000000001".into(),
                name: "deploy".into(),
                item_type: VaultItemType::SshKey,
                subtitle: None,
                uris: Vec::new(),
                favorite: false,
                folder: None,
                filled_fields: None,
                custom_fields: None,
                edit_refusal: None,
                trash_refusal: None,
                card: None,
                identity: None,
            },
        ];
        assert_eq!(
            vault_items(Style::PLAIN, &items, None),
            "NAME    TYPE     SUBTITLE  ID\n\
             GitHub  login    ana       0b9c1a6e\n\
             deploy  ssh key            7f1e2d3c\n"
        );
        assert_eq!(vault_items(Style::PLAIN, &[], None), "The vault has no items.\n");
        assert_eq!(
            vault_items(Style::PLAIN, &[], Some("gitlab")),
            "No item of the vault matches \"gitlab\".\n"
        );
    }

    #[test]
    fn every_item_type_has_words() {
        let cases = [
            (VaultItemType::Login, "login"),
            (VaultItemType::SecureNote, "note"),
            (VaultItemType::Card, "card"),
            (VaultItemType::Identity, "identity"),
            (VaultItemType::SshKey, "ssh key"),
            (VaultItemType::BankAccount, "bank account"),
            (VaultItemType::DriversLicense, "licence"),
            (VaultItemType::Passport, "passport"),
            (VaultItemType::Other, "other"),
        ];
        for (item_type, words) in cases {
            assert_eq!(item_type_words(item_type), words);
        }
    }

    #[test]
    fn autostart_status_points_out_a_moved_agent() {
        let here = PathBuf::from("/opt/chaveiro/chaveiro-agent");
        let registered = AutostartState::Registered { program: here.clone() };
        assert_eq!(
            autostart_status(&AutostartState::NotRegistered, Some(&here)),
            "The agent does not start at login. Enable it with `chaveiro autostart enable`.\n"
        );
        assert_eq!(
            autostart_status(&registered, Some(&here)),
            "The agent starts at login (/opt/chaveiro/chaveiro-agent).\n"
        );
        assert_eq!(
            autostart_status(&registered, None),
            "The agent starts at login (/opt/chaveiro/chaveiro-agent).\n"
        );
        assert_eq!(
            autostart_status(&registered, Some(Path::new("/usr/bin/chaveiro-agent"))),
            "The agent starts at login from /opt/chaveiro/chaveiro-agent, not from /usr/bin/chaveiro-agent.\nRun `chaveiro autostart enable` to start this one instead.\n"
        );
    }

    #[test]
    fn autostart_changes_say_what_happened() {
        assert_eq!(autostart_enabled(true), "The agent starts at login, and is running now.\n");
        assert!(autostart_enabled(false).contains("has not answered yet"));
        assert_eq!(
            autostart_enabled_at_next_login(),
            "The agent is registered and starts at your next login. There is no login session to start it in now.\n"
        );
        assert!(autostart_disabled(true).contains("keeps running until `chaveiro stop`"));
        assert_eq!(
            autostart_disabled(false),
            "The agent did not start at login; nothing changed.\n"
        );
    }

    #[test]
    fn durations_use_at_most_two_units() {
        let cases = [
            (0, "0s"),
            (45, "45s"),
            (60, "1m"),
            (725, "12m"),
            (3600, "1h"),
            (11_520, "3h 12m"),
            (86_400, "1d"),
            (187_200, "2d 4h"),
            (86_400 + 59 * 60, "1d"),
        ];
        for (seconds, expected) in cases {
            assert_eq!(human_duration(seconds), expected, "seconds {seconds}");
        }
    }

    #[test]
    fn status_shows_the_daemon_at_a_glance() {
        assert_eq!(
            status(Style::PLAIN, &sample_status()),
            "chaveiro-agent 0.1.0 · pid 4242 · up 3h 12m\n\
             \x20 keys      2 served, 1 unlocked\n\
             \x20 agent     /run/user/1000/chaveiro/agent.sock\n\
             \x20 config    /home/ana/.config/chaveiro/config.toml\n\
             \x20 prompter  /usr/bin/chaveiro-prompt\n\
             \x20 hardened  2 measures in effect\n"
        );
    }

    #[test]
    fn status_says_where_the_vault_keeps_its_secrets() {
        let with_keyring = DaemonStatus {
            vault: Some(sample_vault(VaultState::Locked)),
            credential_store: Some("Secret Service, collection \"Login\"".into()),
            ..sample_status()
        };
        let text = status(Style::PLAIN, &with_keyring);
        let row = "  secrets   Secret Service, collection \"Login\"\n";
        let (vault, secrets, agent) =
            (text.find("  vault "), text.find(row), text.find("  agent "));
        assert!(
            matches!((vault, secrets, agent), (Some(v), Some(s), Some(a)) if v < s && s < a),
            "(status with a keyring): expected the store's row between the vault's and the \
             agent's | received:\n{text}"
        );
        // No vault, no secrets to place: the row is left out.
        assert!(
            !status(Style::PLAIN, &sample_status()).contains("secrets"),
            "(status without a vault): expected no row for the store"
        );
    }

    #[test]
    fn status_says_whether_the_helpers_are_readable_only_when_it_is_known() {
        let unknown = DaemonStatus { helpers_readable: None, ..sample_status() };
        assert!(!status(Style::PLAIN, &unknown).contains("helpers"), "(not measured)");
        let readable = DaemonStatus { helpers_readable: Some(true), ..sample_status() };
        assert!(
            status(Style::PLAIN, &readable).contains(
                "\n  helpers   readable by your programs (open to attach to until they harden \
                 themselves)\n"
            ),
            "(readable): received:\n{}",
            status(Style::PLAIN, &readable)
        );
        let sealed = DaemonStatus { helpers_readable: Some(false), ..sample_status() };
        assert!(
            status(Style::PLAIN, &sealed)
                .contains("\n  helpers   not readable by your programs (started non-dumpable)\n"),
            "(not readable): received:\n{}",
            status(Style::PLAIN, &sealed)
        );
    }

    #[test]
    fn status_warns_when_the_daemon_is_not_hardened() {
        let unprotected = DaemonStatus { hardening: Vec::new(), ..sample_status() };
        let text = status(Style::PLAIN, &unprotected);
        assert!(
            text.contains("  hardened  no (other programs of yours can read the agent's memory)\n"),
            "received:\n{text}"
        );
        let one = DaemonStatus { hardening: vec!["not_dumpable".into()], ..sample_status() };
        assert!(status(Style::PLAIN, &one).contains("  hardened  1 measure in effect\n"));
    }

    #[test]
    fn ssh_unlock_says_for_how_long_the_key_is_kept() {
        assert_eq!(ssh_unlocked("work", false, Some(3600)), "Unlocked work for 1h.\n");
        assert_eq!(ssh_unlocked("work", false, None), "Unlocked work until it is locked.\n");
        assert!(ssh_unlocked("work", false, Some(0)).ends_with("it is locked again.\n"));
        assert_eq!(
            ssh_unlocked("work", true, Some(5400)),
            "work was already unlocked, for 1h 30m more.\n"
        );
        assert_eq!(
            ssh_unlocked("work", true, None),
            "work was already unlocked, until it is locked.\n"
        );
    }

    #[test]
    fn status_points_out_what_does_not_work() {
        let broken = DaemonStatus {
            keys: 1,
            unlocked_keys: 0,
            wsl_endpoint: Some(r"\\.\pipe\chaveiro-ana-wsl".into()),
            prompter_available: false,
            problems: vec![Problem {
                kind: Some(ProblemKind::Key),
                subject: "old".into(),
                message: "(key file): expected a readable file | received: not found".into(),
            }],
            ..sample_status()
        };
        let text = status(Style::PLAIN, &broken);
        assert!(text.contains("  keys      1 served, all locked\n"), "received:\n{text}");
        assert!(text.contains("  wsl       \\\\.\\pipe\\chaveiro-ana-wsl\n"), "received:\n{text}");
        assert!(
            text.contains(
                "(no dialog can open: signatures that need an approval are refused; \
                 `chaveiro ssh unlock <key>` asks in this terminal"
            ),
            "received:\n{text}"
        );
        assert!(
            text.ends_with(
                "\nproblems\n  old  (key file): expected a readable file | received: not found\n"
            ),
            "received:\n{text}"
        );
        let none = DaemonStatus { keys: 0, unlocked_keys: 0, ..sample_status() };
        assert!(status(Style::PLAIN, &none).contains("  keys      none served\n"));
    }

    #[test]
    fn a_certificate_that_is_not_offered_is_listed_among_the_problems_of_the_status() {
        let status_with = DaemonStatus {
            problems: vec![Problem {
                kind: Some(ProblemKind::Certificate),
                subject: "work".into(),
                message: "(certificate): expected one valid now | received: one that ended 2026-12-07 14:00:00 UTC (key id \"alice\", serial 7)".into(),
            }],
            ..sample_status()
        };
        assert!(
            status(Style::PLAIN, &status_with).ends_with(
                "\nproblems\n  work  (certificate): expected one valid now | received: one that ended 2026-12-07 14:00:00 UTC (key id \"alice\", serial 7)\n"
            ),
            "(status text)"
        );
        // Programs read the kind, which stays the same word.
        let json = serde_json::to_string(&status_with.problems[0]).unwrap();
        assert!(json.starts_with(r#"{"kind":"certificate","subject":"work""#), "received: {json}");
    }

    #[test]
    fn keys_are_aligned_in_columns() {
        let keys = [
            key(
                "work",
                "ED25519",
                SshKeyState::Unlocked { remaining_seconds: Some(28_320) },
                &["local"],
            ),
            key("deploy-prod", "RSA 3072", SshKeyState::Locked, &["local", "forwarded:bastion"]),
            key("ci", "ECDSA P-256", SshKeyState::Unlocked { remaining_seconds: None }, &["wsl"]),
        ];
        assert_eq!(
            keys_table(Style::PLAIN, &keys),
            "NAME         TYPE         STATE            GATE     RETAIN  ORIGINS\n\
             work         ED25519      unlocked 7h 52m  confirm  8h      local\n\
             deploy-prod  RSA 3072     locked           confirm  8h      local, forwarded:bastion\n\
             ci           ECDSA P-256  unlocked         confirm  8h      wsl\n"
        );
    }

    fn certificate(
        state: SshKeyCertificateState,
        principals: &[&str],
        valid_before: Option<u64>,
    ) -> SshKeyCertificate {
        SshKeyCertificate {
            state,
            problem: None,
            details: Some(SshKeyCertificateDetails {
                key_id: "alice@example.com".into(),
                serial: 7,
                principals: principals.iter().map(|principal| (*principal).to_owned()).collect(),
                valid_after: 1_796_652_000,
                valid_before,
                authority: "SHA256:authority".into(),
            }),
        }
    }

    #[test]
    fn a_certificate_column_appears_only_when_a_key_has_one() {
        let plain = key("work", "ED25519", SshKeyState::Locked, &["local"]);
        assert!(
            !keys_table(Style::PLAIN, std::slice::from_ref(&plain)).contains("CERTIFICATE"),
            "(keys with no certificate): expected the table as before"
        );

        let keys = [
            SshKey {
                certificate: Some(certificate(
                    SshKeyCertificateState::Offered,
                    &["alice", "deploy"],
                    Some(1_796_738_400),
                )),
                ..key("laptop", "ED25519", SshKeyState::Locked, &["local"])
            },
            plain,
            SshKey {
                certificate: Some(certificate(
                    SshKeyCertificateState::Expired,
                    &[],
                    Some(1_796_652_000),
                )),
                ..key("old", "ED25519", SshKeyState::Locked, &["local"])
            },
            SshKey {
                certificate: Some(SshKeyCertificate {
                    state: SshKeyCertificateState::Unusable,
                    problem: Some("p".into()),
                    details: None,
                }),
                ..key("bad", "ED25519", SshKeyState::Locked, &["local"])
            },
        ];
        assert_eq!(
            keys_table(Style::PLAIN, &keys),
            "NAME    TYPE     STATE   GATE     RETAIN  ORIGINS  CERTIFICATE\n\
             laptop  ED25519  locked  confirm  8h      local    alice,deploy until 2026-12-08 14:00:00 UTC\n\
             work    ED25519  locked  confirm  8h      local    -\n\
             old     ED25519  locked  confirm  8h      local    any user expired 2026-12-07 14:00:00 UTC\n\
             bad     ED25519  locked  confirm  8h      local    unusable\n"
        );
    }

    #[test]
    fn colors_do_not_shift_the_columns() {
        let keys = [
            key(
                "work",
                "ED25519",
                SshKeyState::Unlocked { remaining_seconds: Some(60) },
                &["local"],
            ),
            key("deploy", "RSA 3072", SshKeyState::Locked, &["local"]),
        ];
        let colored = keys_table(Style { color: true }, &keys);
        assert!(colored.contains("\u{1b}[32munlocked 1m\u{1b}[0m"), "received: {colored:?}");
        // Without the escape sequences the text is the plain table.
        let mut stripped = String::new();
        let mut rest = colored.as_str();
        while let Some(start) = rest.find('\u{1b}') {
            stripped.push_str(&rest[..start]);
            rest = &rest[start..];
            rest = &rest[rest.find('m').unwrap() + 1..];
        }
        stripped.push_str(rest);
        assert_eq!(stripped, keys_table(Style::PLAIN, &keys));
    }

    #[test]
    fn a_key_file_without_a_passphrase_is_not_called_locked() {
        let plain = SshKey {
            passphrase: Some(false),
            ..key("plain", "ED25519", SshKeyState::Locked, &["local"])
        };
        // An agent too old to say reads as before.
        let unknown =
            SshKey { passphrase: None, ..key("old", "ED25519", SshKeyState::Locked, &["local"]) };
        let table = keys_table(Style::PLAIN, &[plain, unknown]);
        let state_of = |name: &str| {
            let row = table.lines().find(|line| line.starts_with(name)).unwrap_or_default();
            row.split("ED25519").nth(1).unwrap_or_default().split("confirm").next().unwrap().trim()
        };
        assert_eq!(state_of("plain"), "no passphrase", "received: {table}");
        assert_eq!(state_of("old"), "locked", "received: {table}");
    }

    #[test]
    fn no_keys_says_how_to_add_one() {
        let text = keys_table(Style::PLAIN, &[]);
        assert!(text.starts_with("No SSH keys are served."), "received: {text}");
        assert!(text.contains("[keys.<name>]") && text.contains("chaveiro reload"));
    }

    #[test]
    fn no_keys_with_problems_points_at_the_status_instead_of_advising_to_add_one() {
        assert_eq!(
            no_keys_served(&NoKeys::Failed(1)),
            "No SSH keys are served: the agent reported 1 problem loading the configured keys. \
             `chaveiro status` shows it.\n"
        );
        let several = no_keys_served(&NoKeys::Failed(3));
        assert!(several.contains("reported 3 problems") && several.contains("shows them"));
        assert!(!several.contains("Add one"), "received: {several}");
    }

    #[test]
    fn no_keys_with_a_vault_to_open_says_how_to_open_it() {
        let locked = no_keys_served(&NoKeys::VaultLocked);
        assert!(locked.contains("vault is locked") && locked.contains("`chaveiro vault unlock`"));
        let logged_out = no_keys_served(&NoKeys::VaultLoggedOut);
        assert!(logged_out.contains("`chaveiro vault login`"), "received: {logged_out}");
        for text in [locked, logged_out] {
            assert!(!text.contains("Add one"), "received: {text}");
        }
    }

    #[test]
    fn public_keys_are_authorized_keys_lines() {
        let keys = [
            key("work", "ED25519", SshKeyState::Locked, &["local"]),
            key("ci", "ED25519", SshKeyState::Locked, &["local"]),
        ];
        assert_eq!(public_keys(&keys), "ssh-ed25519 AAAA work\nssh-ed25519 AAAA ci\n");
        assert_eq!(public_keys(&[]), "");
    }

    fn records() -> Vec<AuditRecord> {
        vec![
            AuditRecord {
                time: "2026-12-07T17:36:40.123Z".into(),
                event: AuditEvent {
                    subject: Some("work".into()),
                    purpose: Some("login tester".into()),
                    host: Some("[localhost]:2222".into()),
                    origin: Some("local".into()),
                    approval: Some("passphrase".into()),
                    process: Some(AuditProcess {
                        pid: 46_208,
                        name: "ssh".into(),
                        executable: None,
                        ancestors: Vec::new(),
                    }),
                    ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed)
                },
            },
            AuditRecord {
                time: "2026-12-07T17:36:41.000Z".into(),
                event: AuditEvent {
                    subject: Some("work".into()),
                    purpose: Some("signature git".into()),
                    origin: Some("forwarded:[localhost]:2223".into()),
                    reason: Some("origin-not-allowed".into()),
                    ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused)
                },
            },
            AuditRecord {
                time: "2026-12-07T18:00:00.000Z".into(),
                event: AuditEvent {
                    reason: Some("screen-lock".into()),
                    ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
                },
            },
            AuditRecord {
                time: "2026-12-07T18:05:00.000Z".into(),
                event: AuditEvent {
                    subject: Some("work".into()),
                    subject_id: Some("SHA256:abc".into()),
                    origin: Some("local".into()),
                    reason: Some("user".into()),
                    process: Some(AuditProcess {
                        pid: 5_120,
                        name: "chaveiro".into(),
                        executable: None,
                        ancestors: Vec::new(),
                    }),
                    ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
                },
            },
            AuditRecord {
                time: "2026-12-07T18:10:00.000Z".into(),
                event: AuditEvent {
                    reason: Some("expired".into()),
                    ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
                },
            },
        ]
    }

    /// A zone 3 hours behind UTC that moves to 2 hours behind at 18:00 UTC on 2026-12-07,
    /// in the middle of [`records`].
    struct SummerTimeAtSix;

    impl UtcOffsets for SummerTimeAtSix {
        fn utc_offset_at(&self, unix_seconds: u64) -> Option<i32> {
            const SIX_PM_UTC: u64 = 1_796_666_400; // 2026-12-07T18:00:00Z
            Some(if unix_seconds < SIX_PM_UTC { -3 * 3600 } else { -2 * 3600 })
        }
    }

    /// A system that cannot say what its offset is.
    struct UnknownOffsets;

    impl UtcOffsets for UnknownOffsets {
        fn utc_offset_at(&self, _unix_seconds: u64) -> Option<i32> {
            None
        }
    }

    #[test]
    fn audit_records_read_as_sentences_in_columns() {
        assert_eq!(
            audit_table(Style::PLAIN, &records(), &SummerTimeAtSix),
            "TIME                      RESULT   WHAT  KEY   FOR                               FROM                        HOW                 BY\n\
             12-07 14:36:40 UTC-03:00  allowed  sign  work  login tester at [localhost]:2222  local                       passphrase          ssh (46208)\n\
             12-07 14:36:41 UTC-03:00  refused  sign  work  signature git                     forwarded:[localhost]:2223  origin-not-allowed  -\n\
             12-07 16:00:00 UTC-02:00  allowed  lock  -     -                                 -                           screen-lock         -\n\
             12-07 16:05:00 UTC-02:00  allowed  lock  work  -                                 local                       user                chaveiro (5120)\n\
             12-07 16:10:00 UTC-02:00  allowed  lock  -     -                                 -                           expired             -\n"
        );
        assert_eq!(audit_table(Style::PLAIN, &[], &SummerTimeAtSix), "The audit log is empty.\n");
    }

    #[test]
    fn a_log_with_signatures_refused_for_want_of_a_dialog_says_what_to_do() {
        let mut with_headless = records();
        with_headless[1].event.reason = Some("no-prompter".into());
        let text = audit_table(Style::PLAIN, &with_headless, &SummerTimeAtSix);
        assert!(
            text.ends_with(
                "\nno-prompter: no dialog could open. `chaveiro ssh unlock <key>` asks for the \
                 passphrase in a terminal; a key with gate = \"none\" then signs unattended.\n"
            ),
            "received:\n{text}"
        );
        assert!(!audit_table(Style::PLAIN, &records(), &SummerTimeAtSix).contains("no-prompter:"));
    }

    #[test]
    fn a_log_time_is_local_with_its_offset_or_else_utc() {
        assert_eq!(
            short_time("2026-12-07T17:36:40.123Z", &SummerTimeAtSix),
            "12-07 14:36:40 UTC-03:00"
        );
        assert_eq!(short_time("2026-12-07T17:36:40.123Z", &UnknownOffsets), "12-07 17:36:40 UTC");
    }

    #[test]
    fn time_of_another_shape_is_shown_as_it_is() {
        assert_eq!(short_time("yesterday", &SummerTimeAtSix), "yesterday");
        assert_eq!(short_time("", &SummerTimeAtSix), "");
    }

    #[test]
    fn audit_json_is_one_record_per_line() {
        let lines = audit_json_lines(&records());
        assert_eq!(lines.lines().count(), records().len());
        assert!(
            lines.starts_with(
                r#"{"time":"2026-12-07T17:36:40.123Z","action":"sign","outcome":"allowed""#
            ),
            "received: {lines}"
        );
    }

    fn chain_break(problem: AuditChainProblem, line: Option<u64>) -> AuditChainBreak {
        AuditChainBreak {
            file: "audit.jsonl.1".into(),
            line,
            problem,
            expected: "3fa1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
            found: Some("99be01aa77665544".into()),
        }
    }

    #[test]
    fn an_intact_chain_reports_nothing() {
        assert_eq!(audit_chain_report(Style::PLAIN, &[]), "");
    }

    #[test]
    fn a_broken_chain_names_the_line_the_file_and_the_hashes() {
        let report = audit_chain_report(
            Style::PLAIN,
            &[
                chain_break(AuditChainProblem::Mismatch, Some(12)),
                chain_break(AuditChainProblem::Missing, Some(40)),
                chain_break(AuditChainProblem::Tail, None),
            ],
        );
        assert_eq!(
            report,
            "The audit log was changed after it was written: its hash chain breaks in 3 places.\n\
             \x20 audit.jsonl.1 line 12: expected the hash of the line before it to be 3fa1c2d4e5f60718... | received: 99be01aa77665544 (the line before it was edited, or lines between them were removed)\n\
             \x20 audit.jsonl.1 line 40: expected the hash of the line before it to be 3fa1c2d4e5f60718... | received: no hash (cut out: the lines before it carry one)\n\
             \x20 audit.jsonl.1 end: expected the newest line to hash to 3fa1c2d4e5f60718..., the one the agent wrote last | received: 99be01aa77665544 (lines were cut off the end of the log, or it was replaced)\n"
        );
    }

    #[test]
    fn one_break_is_one_place_and_a_missing_hash_reads_as_none() {
        let tail = AuditChainBreak { found: None, ..chain_break(AuditChainProblem::Tail, None) };
        let report = audit_chain_report(Style::PLAIN, &[tail]);
        assert!(report.contains("breaks in 1 place.\n"), "received: {report}");
        assert!(report.contains("received: none ("), "received: {report}");
    }

    #[test]
    fn every_outcome_and_action_has_a_word() {
        let outcomes = [
            (AuditOutcome::Allowed, "allowed"),
            (AuditOutcome::Denied, "denied"),
            (AuditOutcome::Refused, "refused"),
            (AuditOutcome::Failed, "failed"),
        ];
        for (outcome, word) in outcomes {
            assert_eq!(outcome_word(outcome).0, word);
        }
        let actions = [
            (AuditAction::Sign, "sign"),
            (AuditAction::Reveal, "reveal"),
            (AuditAction::Unlock, "unlock"),
            (AuditAction::Lock, "lock"),
            (AuditAction::Login, "login"),
            (AuditAction::Logout, "logout"),
            (AuditAction::Mutate, "mutate"),
            (AuditAction::Policy, "policy"),
            (AuditAction::Write, "write"),
            (AuditAction::Helper, "helper"),
            (AuditAction::Unknown, "unknown"),
        ];
        for (action, word) in actions {
            assert_eq!(action.as_str(), word);
        }
    }

    #[test]
    fn a_record_from_a_newer_agent_is_listed_with_what_is_known() {
        let line = r#"{"time":"2026-12-08T10:00:00.000Z","action":"teleport","outcome":"postponed","subject":"work","purpose":"somewhere"}"#;
        let record: AuditRecord = serde_json::from_str(line).unwrap();
        let out = audit_table(Style::PLAIN, &[record], &SummerTimeAtSix);
        let row = out.lines().nth(1).unwrap_or_default();
        for part in ["unknown", "work", "somewhere"] {
            assert!(row.contains(part), "(log line): expected {part} | received: {row}");
        }
    }

    #[test]
    fn a_policy_edit_shows_what_changed_and_how_it_was_approved() {
        let record = |outcome, approval: Option<&str>, reason: Option<&str>| AuditRecord {
            time: "2026-12-08T10:00:00.000Z".into(),
            event: AuditEvent {
                subject: Some("work".into()),
                purpose: Some("gate confirm → none; retain 8h → session".into()),
                origin: Some("local".into()),
                approval: approval.map(str::to_owned),
                reason: reason.map(str::to_owned),
                ..AuditEvent::new(AuditAction::Policy, outcome)
            },
        };
        let out = audit_table(
            Style::PLAIN,
            &[
                record(AuditOutcome::Allowed, Some("passphrase"), None),
                record(AuditOutcome::Denied, None, Some("user-denied")),
            ],
            &SummerTimeAtSix,
        );
        let lines: Vec<&str> = out.lines().collect();
        for (line, how) in [(lines[1], "passphrase"), (lines[2], "user-denied")] {
            for part in ["policy", "work", "gate confirm → none; retain 8h → session", how] {
                assert!(line.contains(part), "(log line): expected {part} | received: {line}");
            }
        }
    }

    #[test]
    fn lock_and_reload_say_what_changed() {
        assert_eq!(locked(Some("work"), 1), "Locked work.\n");
        assert_eq!(locked(Some("work"), 0), "work was already locked.\n");
        assert_eq!(locked(None, 0), "No key was unlocked.\n");
        assert_eq!(locked(None, 1), "Locked 1 key.\n");
        assert_eq!(locked(None, 3), "Locked 3 keys.\n");

        assert_eq!(reloaded(Style::PLAIN, 2, &[]), "Configuration reloaded: 2 keys served.\n");
        assert_eq!(reloaded(Style::PLAIN, 1, &[]), "Configuration reloaded: 1 key served.\n");
        let problem = Problem {
            kind: Some(ProblemKind::Key),
            subject: "old".into(),
            message: "not found".into(),
        };
        assert_eq!(
            reloaded(Style::PLAIN, 0, &[problem]),
            "Configuration reloaded: no keys served.\n\nproblems\n  old  not found\n"
        );
    }

    #[test]
    fn a_missing_agent_on_linux_names_systemd_the_journal_and_the_log_file() {
        let control = Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/control.sock"));
        let log = Path::new("/home/ana/.local/state/chaveiro/agent.log");
        assert_eq!(
            agent_not_running(System::Linux, &control, log, None),
            "the agent is not running (nothing listens on /run/user/1000/chaveiro/control.sock).\n\
             Start it with `chaveiro-agent`, or with `systemctl --user start chaveiro-agent` once \
             `chaveiro autostart enable` has installed its service.\n\
             If it stops at once, its errors are in /home/ana/.local/state/chaveiro/agent.log and \
             in `journalctl --user -u chaveiro-agent`. `chaveiro-agent --check` validates the \
             configuration without starting it."
        );
    }

    #[test]
    fn a_missing_agent_on_windows_and_macos_names_the_log_file_and_no_systemd() {
        let pipe = Endpoint::NamedPipe("chaveiro-ana-control".into());
        let log = Path::new("C:/Users/ana/AppData/Local/chaveiro/agent.log");
        let text = agent_not_running(System::Windows, &pipe, log, None);
        assert_eq!(
            text,
            "the agent is not running (nothing listens on \\\\.\\pipe\\chaveiro-ana-control).\n\
             Start it with `chaveiro-agent`.\n\
             If it stops at once, its errors are in C:/Users/ana/AppData/Local/chaveiro/agent.log. \
             `chaveiro-agent --check` validates the configuration without starting it."
        );
        let socket = Endpoint::UnixSocket(PathBuf::from("/Users/ana/.chaveiro/control.sock"));
        let text = agent_not_running(System::MacOs, &socket, Path::new("/log/agent.log"), None);
        assert!(!text.contains("systemctl") && !text.contains("journalctl"), "{text}");
        assert!(text.contains("errors are in /log/agent.log."), "{text}");
    }

    #[test]
    fn a_missing_agent_names_an_endpoint_variable_set_in_this_shell() {
        let pipe = Endpoint::NamedPipe("sandbox-control".into());
        let text = agent_not_running(
            System::Windows,
            &pipe,
            Path::new("agent.log"),
            Some(("CHAVEIRO_PIPE_PREFIX", "sandbox")),
        );
        assert!(
            text.ends_with(
                "\nCHAVEIRO_PIPE_PREFIX is set in this shell (sandbox), so this looked for the \
                 agent started with it. Unset it to reach an agent started without."
            ),
            "{text}"
        );
        assert_eq!(endpoint_variable(System::Windows), "CHAVEIRO_PIPE_PREFIX");
        assert_eq!(endpoint_variable(System::Linux), "CHAVEIRO_RUNTIME_DIR");
        assert_eq!(endpoint_variable(System::MacOs), "CHAVEIRO_RUNTIME_DIR");
    }

    #[test]
    fn setup_gives_the_lines_to_paste_for_each_kind_of_endpoint() {
        let socket = Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock"));
        let text = ssh_setup(Style::PLAIN, &socket);
        assert!(
            text.contains("        IdentityAgent /run/user/1000/chaveiro/agent.sock\n"),
            "{text}"
        );
        assert!(
            text.contains("    export SSH_AUTH_SOCK=/run/user/1000/chaveiro/agent.sock\n"),
            "{text}"
        );
        // The Windows-only settings are not for a system whose git reaches a socket.
        assert!(!text.contains("core.sshCommand") && !text.contains("gpg.ssh.program"), "{text}");

        let pipe = Endpoint::NamedPipe("chaveiro-ana-agent".into());
        let text = ssh_setup(Style::PLAIN, &pipe);
        // Forward slashes: the OpenSSH configuration parser eats a backslash.
        assert!(text.contains("        IdentityAgent //./pipe/chaveiro-ana-agent\n"), "{text}");
        assert!(
            text.contains("    setx SSH_AUTH_SOCK \\\\.\\pipe\\chaveiro-ana-agent\n"),
            "{text}"
        );
        assert!(text.contains("git config --global core.sshCommand"), "{text}");
    }

    #[test]
    fn setup_says_ssh_add_reads_only_the_environment() {
        for agent in [
            Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock")),
            Endpoint::NamedPipe("chaveiro-ana-agent".into()),
        ] {
            let text = ssh_setup(Style::PLAIN, &agent);
            assert!(
                text.contains(
                    "ssh-add and other programs that only read the environment ignore IdentityAgent. For them:\n"
                ),
                "(environment paragraph): expected it to name ssh-add and IdentityAgent | received:\n{text}"
            );
            assert!(
                text.ends_with(
                    "Then, with SSH_AUTH_SOCK set, `ssh-add -l` lists the keys the agent serves.\n"
                ),
                "(last line): expected the check to need SSH_AUTH_SOCK | received:\n{text}"
            );
        }
        let pipe = ssh_setup(Style::PLAIN, &Endpoint::NamedPipe("p".into()));
        assert!(
            pipe.contains("setx only reaches terminals opened after it: open a new one.\n"),
            "(setx): expected the new-terminal note | received:\n{pipe}"
        );
    }

    #[test]
    fn setup_gives_the_git_settings_to_sign_commits_with_the_agent() {
        for agent in [
            Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock")),
            Endpoint::NamedPipe("chaveiro-ana-agent".into()),
        ] {
            let text = ssh_setup(Style::PLAIN, &agent);
            for line in [
                "    git config --global gpg.format ssh\n",
                "    git config --global user.signingkey \"key::ssh-ed25519 AAAA...\"\n",
            ] {
                assert!(text.contains(line), "expected {line:?} | received:\n{text}");
            }
            assert!(
                text.contains("with one line of `chaveiro ssh keys --public`"),
                "(signing key): expected where the key comes from | received:\n{text}"
            );
        }
    }

    #[test]
    fn setup_on_windows_covers_commit_signing_too() {
        // git signs with ssh-keygen, and the one it ships cannot reach a pipe either.
        let text = ssh_setup(Style::PLAIN, &Endpoint::NamedPipe("chaveiro-ana-agent".into()));
        assert!(
            text.contains(
                "    git config --global gpg.ssh.program C:/Windows/System32/OpenSSH/ssh-keygen.exe\n"
            ),
            "expected the gpg.ssh.program setting | received:\n{text}"
        );
    }

    #[test]
    fn a_generated_password_whose_sync_failed_says_to_sync_before_reading_it() {
        let answer = |sync_problem: Option<&str>| VaultWritten {
            item: "Mail".into(),
            item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
            sync_problem: sync_problem.map(str::to_owned),
        };
        assert_eq!(
            vault_written(Written::Created("login"), &answer(None), true),
            "Saved the new login Mail (3f1c2a9e). Its password was generated: `chaveiro vault \
             get 3f1c2a9e` prints it.\n"
        );
        assert_eq!(
            vault_written(Written::Edited, &answer(Some("(sync): offline")), true),
            "Saved the changes to Mail (3f1c2a9e). Its password was generated: run `chaveiro \
             vault sync`, then `chaveiro vault get 3f1c2a9e` prints it.\nThe server has it, but \
             this device does not show it yet: (sync): offline. `chaveiro vault sync` brings \
             it.\n"
        );
        assert_eq!(
            vault_written(Written::Trashed, &answer(None), false),
            "Moved Mail (3f1c2a9e) to the trash; `chaveiro vault restore 3f1c2a9e` brings it \
             back.\n"
        );
        assert_eq!(
            vault_written(Written::Created("card"), &answer(None), false),
            "Saved the new card Mail (3f1c2a9e).\n"
        );
        assert_eq!(
            vault_written(Written::Restored, &answer(None), false),
            "Brought Mail (3f1c2a9e) back from the trash.\n"
        );
    }

    #[test]
    fn the_trash_listing_says_when_it_is_empty_and_lists_like_the_vault() {
        assert_eq!(trashed_items(Style::PLAIN, &[], None), "The trash is empty.\n");
        assert_eq!(
            trashed_items(Style::PLAIN, &[], Some("git")),
            "No item in the trash matches \"git\".\n"
        );
        let item = VaultItem {
            id: "3f1c2a9e-77aa".into(),
            name: "GitHub".into(),
            item_type: VaultItemType::Login,
            subtitle: Some("ana".into()),
            uris: Vec::new(),
            favorite: false,
            folder: None,
            filled_fields: None,
            custom_fields: None,
            edit_refusal: None,
            trash_refusal: None,
            card: None,
            identity: None,
        };
        let items = [item];
        assert_eq!(
            trashed_items(Style::PLAIN, &items, None),
            vault_items(Style::PLAIN, &items, None)
        );
    }
}
