// SPDX-License-Identifier: GPL-3.0-or-later

//! [`FixtureDaemon`]: a daemon made of JSON files, for `chaveiro-gui --fixture <dir>`.
//!
//! It answers the control requests the window sends from canned data and keeps the state
//! a session changes (a lock, an unlock, a sync) in memory, and tells subscriptions about
//! each change with the events the daemon sends. Nothing is written back. The
//! directories under `fixtures/` in this crate are the scenarios: a vault of some forty
//! items, a locked and a logged-out one, a failing sync, an absent agent, and five
//! thousand items for performance.
//!
//! A scenario directory holds `fixture.json` ([`Scenario`]) and any of these files; a
//! file it lacks is read from the directory its `base` names:
//!
//! | File | Holds |
//! | --- | --- |
//! | `status.json` | the answer to `status`, the vault included |
//! | `ssh-keys.json` | the answer to `ssh-keys` |
//! | `items.json` | the answer to `vault-items` |
//! | `secrets.json` | made-up field values by item id: `{"<id>": {"password": "..."}}` |
//!
//! The secrets are invented for the fixtures and protect nothing.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chaveiro_proto::{
    ControlError, DaemonStatus, ErrorCode, Event, Request, Response, SecretText, SshKey,
    SshKeyState, VaultChange, VaultFieldValue, VaultItem, VaultItemType, VaultState, VaultStatus,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::daemon::{Daemon, DaemonError, EventFeed};
use crate::fields::{FieldSource, fields_of};

/// How a scenario differs from the data its files hold. Every field is optional.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Scenario {
    /// A directory, relative to this one, to read the files this one lacks from.
    pub base: Option<PathBuf>,
    /// Behave as if no agent were running: every request fails to connect.
    pub absent: bool,
    /// The vault's state, in place of the one in `status.json`.
    pub vault_state: Option<VaultState>,
    /// Why the latest sync failed, in place of the one in `status.json`. Every sync in the
    /// session fails with it too.
    pub sync_problem: Option<String>,
    /// The email `[vault]` of the configuration names, used by a login that names none.
    pub configured_email: Option<String>,
    /// Make up this many items in place of `items.json`.
    pub generated_items: Option<usize>,
    /// How long a dialog of the daemon takes to be answered, in milliseconds: unlock,
    /// login, and every secret field while `gate` is `confirm`.
    pub dialog_ms: u64,
    /// How long a sync takes, in milliseconds.
    pub sync_ms: u64,
    /// `confirm` (the default) asks before each secret field; `none` releases it at once.
    pub gate: Option<String>,
    /// Fields whose dialog the user denies.
    pub deny_fields: Vec<String>,
    /// Behave as a daemon older than events: `watch` is a request it does not know, so the
    /// window falls back to polling. Its items do not list their filled fields, its keys
    /// do not say whether a passphrase protects them, and its status carries none of the
    /// vault's settings.
    pub without_events: bool,
    /// `clipboard_clear` of the configuration, in seconds; 30 when absent.
    pub clipboard_clear_seconds: Option<u64>,
    /// Subscriptions say this process is the window the daemon started.
    pub as_window: bool,
}

/// The canned data and what the session changed in it.
#[derive(Debug)]
struct FixtureState {
    status: DaemonStatus,
    keys: Vec<SshKey>,
    items: Vec<VaultItem>,
    secrets: HashMap<String, HashMap<String, String>>,
    /// When the copy of the vault was last brought from the server, for `synced_seconds_ago`.
    synced_at: Option<Instant>,
    started: Instant,
    /// The open subscriptions. One whose receiving end is gone is dropped at the next event.
    subscribers: Vec<Sender<Event>>,
}

/// A daemon that answers from a scenario directory. See the [module documentation](self).
#[derive(Debug)]
pub struct FixtureDaemon {
    scenario: Scenario,
    state: Mutex<FixtureState>,
}

fn read_json<T: DeserializeOwned>(path: &Path, shape: &str) -> Result<T, String> {
    let text = fs::read_to_string(path).map_err(|error| {
        format!("({}): expected a readable fixture file | received: {error}", path.display())
    })?;
    serde_json::from_str(&text)
        .map_err(|error| format!("({}): expected {shape} | received: {error}", path.display()))
}

/// The first of `directories` that holds `name`.
fn find_file(directories: &[PathBuf], name: &str) -> Option<PathBuf> {
    directories.iter().map(|directory| directory.join(name)).find(|path| path.is_file())
}

fn unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}

/// A six-digit code that changes every 30 seconds, as a TOTP code does.
fn made_up_totp(seed: &str, unix: u64) -> (String, u32) {
    let step = unix / 30;
    let mixed = seed.bytes().fold(step.wrapping_mul(2_654_435_761), |hash, byte| {
        hash.rotate_left(5) ^ u64::from(byte).wrapping_mul(0x9e37_79b9)
    });
    let remaining = 30 - u32::try_from(unix % 30).unwrap_or(0);
    (format!("{:06}", mixed % 1_000_000), remaining)
}

const GENERATED_NAMES: [&str; 24] = [
    "Atlas",
    "Borealis",
    "Cobalt",
    "Dune",
    "Ember",
    "Fjord",
    "Garnet",
    "Harbor",
    "Indigo",
    "Juniper",
    "Kestrel",
    "Lumen",
    "Meridian",
    "Nimbus",
    "Onyx",
    "Pioneer",
    "Quartz",
    "Riverbank",
    "Summit",
    "Tundra",
    "Umber",
    "Vertex",
    "Willow",
    "Zephyr",
];

/// `count` items made up from a fixed list of words, mostly logins, the same every time.
fn generated_items(count: usize) -> Vec<VaultItem> {
    (0..count)
        .map(|index| {
            let word =
                GENERATED_NAMES.get(index % GENERATED_NAMES.len()).copied().unwrap_or("Item");
            let item_type = match index % 10 {
                7 => VaultItemType::SecureNote,
                8 => VaultItemType::Card,
                9 => VaultItemType::Identity,
                _ => VaultItemType::Login,
            };
            let host =
                format!("{}{}.example.com", word.to_lowercase(), index / GENERATED_NAMES.len());
            VaultItem {
                id: format!("{index:08x}-0000-4000-8000-{index:012x}"),
                name: format!("{word} {}", index / GENERATED_NAMES.len() + 1),
                item_type,
                subtitle: match item_type {
                    VaultItemType::Login => Some(format!("user{index}@{host}")),
                    VaultItemType::Card => Some(format!("Visa, *{:04}", index % 10_000)),
                    VaultItemType::Identity => Some(format!("{word} Person")),
                    _ => None,
                },
                uris: if item_type == VaultItemType::Login {
                    vec![format!("https://{host}")]
                } else {
                    Vec::new()
                },
                favorite: false,
                folder: None,
                filled_fields: None,
            }
        })
        .collect()
}

fn refusal(code: ErrorCode, message: impl Into<String>) -> DaemonError {
    DaemonError::Refused(ControlError::new(code, message))
}

/// How long a key with `retain` stays unlocked, in seconds: `8h`, `15m` and `30s` are
/// times; `session` and anything else last until logout, which has no count.
fn retained_seconds(retain: &str) -> Option<u64> {
    let unit = match retain.chars().last()? {
        'h' => 3600,
        'm' => 60,
        's' => 1,
        _ => return None,
    };
    let count: u64 = retain.get(..retain.len().saturating_sub(1))?.parse().ok()?;
    count.checked_mul(unit)
}

/// A refusal with the reason the daemon's audit log would record.
fn refusal_for(code: ErrorCode, reason: &str, message: impl Into<String>) -> DaemonError {
    DaemonError::Refused(ControlError::new(code, message).with_reason(reason))
}

/// The names of the fields of `item` that hold a value, as `vault-items` lists them:
/// user name and websites from the listing, the rest from the made-up secrets.
fn filled_fields_of(item: &VaultItem, secrets: Option<&HashMap<String, String>>) -> Vec<String> {
    fields_of(item.item_type)
        .iter()
        .filter(|spec| match spec.source {
            FieldSource::Subtitle => item.subtitle.as_ref().is_some_and(|text| !text.is_empty()),
            FieldSource::Uris => item.uris.iter().any(|uri| !uri.is_empty()),
            FieldSource::Daemon => secrets.is_some_and(|stored| stored.contains_key(spec.name)),
        })
        .map(|spec| spec.name.to_owned())
        .collect()
}

impl FixtureDaemon {
    /// Reads the scenario in `directory`.
    ///
    /// # Errors
    ///
    /// A message naming the file that is missing or not of the expected shape.
    pub fn open(directory: &Path) -> Result<Self, String> {
        let scenario: Scenario =
            read_json(&directory.join("fixture.json"), "a fixture scenario object")?;
        let mut directories = vec![directory.to_path_buf()];
        if let Some(base) = &scenario.base {
            directories.push(directory.join(base));
        }
        let required = |name: &str| {
            find_file(&directories, name).ok_or_else(|| {
                format!(
                    "({name}): expected it in {} or its base | received: no such file",
                    directory.display()
                )
            })
        };
        let mut status: DaemonStatus =
            read_json(&required("status.json")?, "the answer to `status`")?;
        let keys: Vec<SshKey> = read_json(&required("ssh-keys.json")?, "a list of SSH keys")?;
        let items = match scenario.generated_items {
            Some(count) => generated_items(count),
            None => read_json(&required("items.json")?, "a list of vault items")?,
        };
        let secrets: HashMap<String, HashMap<String, String>> =
            match find_file(&directories, "secrets.json") {
                Some(path) => read_json(&path, "field values by item id")?,
                None => HashMap::new(),
            };
        let mut items = items;
        // Made-up items say nothing of their fields, as a daemon older than the list.
        if scenario.generated_items.is_none() && !scenario.without_events {
            for item in &mut items {
                if item.filled_fields.is_none() {
                    item.filled_fields = Some(filled_fields_of(item, secrets.get(&item.id)));
                }
            }
        }
        if let Some(vault) = &mut status.vault {
            if let Some(state) = scenario.vault_state {
                vault.state = state;
                if state == VaultState::LoggedOut {
                    vault.account = None;
                    vault.synced_seconds_ago = None;
                }
            }
            if scenario.sync_problem.is_some() {
                vault.sync_problem.clone_from(&scenario.sync_problem);
            }
        }
        let now = Instant::now();
        let synced_at = status
            .vault
            .as_ref()
            .and_then(|vault| vault.synced_seconds_ago)
            .and_then(|seconds| now.checked_sub(Duration::from_secs(seconds)));
        let started = now.checked_sub(Duration::from_secs(status.uptime_seconds)).unwrap_or(now);
        Ok(Self {
            scenario,
            state: Mutex::new(FixtureState {
                status,
                keys,
                items,
                secrets,
                synced_at,
                started,
                subscribers: Vec::new(),
            }),
        })
    }

    /// Reads the scenario in `directory`, then lets `adjust` change it, for a variant no
    /// directory holds. What the scenario sets up when it opens (the vault's state, a sync
    /// problem, made-up items, the filled fields) keeps the directory's value.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn with_scenario(
        directory: &Path,
        adjust: impl FnOnce(&mut Scenario),
    ) -> Result<Self, String> {
        let mut daemon = Self::open(directory)?;
        adjust(&mut daemon.scenario);
        Ok(daemon)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FixtureState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends `event` to every subscription, as the daemon does after a change.
    fn publish(&self, event: &Event) {
        self.state().subscribers.retain(|subscriber| subscriber.send(event.clone()).is_ok());
    }

    fn publish_vault(&self, change: VaultChange) {
        self.publish(&Event::Vault { change });
    }

    /// Waits as long as the scenario says a dialog of the daemon takes to be answered.
    fn answer_dialog(&self) {
        thread::sleep(Duration::from_millis(self.scenario.dialog_ms));
    }

    fn vault_status(&self) -> Result<VaultStatus, DaemonError> {
        let state = self.state();
        let mut vault = state.status.vault.clone().ok_or_else(|| {
            refusal(ErrorCode::NoVault, "(vault): expected a [vault] section | received: none")
        })?;
        vault.synced_seconds_ago = state.synced_at.map(|at| at.elapsed().as_secs());
        if vault.state == VaultState::LoggedOut {
            vault.synced_seconds_ago = None;
        }
        if !self.scenario.without_events {
            vault.configured_email.clone_from(&self.scenario.configured_email);
            vault.cli_gate = Some(self.scenario.gate.clone().unwrap_or_else(|| "confirm".into()));
            vault.clipboard_clear_seconds =
                Some(self.scenario.clipboard_clear_seconds.unwrap_or(30));
        }
        Ok(vault)
    }

    fn set_vault(&self, change: impl FnOnce(&mut VaultStatus, &mut Option<Instant>)) {
        let mut state = self.state();
        let FixtureState { status, synced_at, .. } = &mut *state;
        if let Some(vault) = &mut status.vault {
            change(vault, synced_at);
        }
    }

    fn require_state(&self, wanted: VaultState, doing: &str) -> Result<VaultStatus, DaemonError> {
        let vault = self.vault_status()?;
        match (vault.state, wanted) {
            (VaultState::LoggedOut, _) if wanted != VaultState::LoggedOut => Err(refusal(
                ErrorCode::VaultLoggedOut,
                format!(
                    "(vault {}): expected an account on this device to {doing} | received: none; `chaveiro vault login` first",
                    vault.server
                ),
            )),
            (VaultState::Locked, VaultState::Unlocked) => Err(refusal(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to {doing} | received: locked",
                    vault.server
                ),
            )),
            _ => Ok(vault),
        }
    }

    fn unlock(&self) -> Result<Response, DaemonError> {
        let vault = self.require_state(VaultState::Locked, "unlock")?;
        if vault.state == VaultState::Locked {
            self.answer_dialog();
            self.set_vault(|vault, synced_at| {
                vault.state = VaultState::Unlocked;
                *synced_at = Some(Instant::now());
            });
            self.publish_vault(VaultChange::Unlocked);
        }
        self.vault_status().map(Response::Vault)
    }

    fn login(&self, email: Option<&str>) -> Result<Response, DaemonError> {
        let vault = self.vault_status()?;
        let email = email
            .map(str::trim)
            .filter(|email| !email.is_empty())
            .map(str::to_owned)
            .or_else(|| self.scenario.configured_email.clone())
            .or(vault.account);
        let Some(email) = email else {
            return Err(refusal(
                ErrorCode::Malformed,
                "(vault login): expected the account's email, in the request or as `email` in [vault] | received: neither",
            ));
        };
        self.answer_dialog();
        self.set_vault(|vault, synced_at| {
            vault.state = VaultState::Unlocked;
            vault.account = Some(email);
            vault.login_required = false;
            vault.reason = None;
            *synced_at = Some(Instant::now());
        });
        self.publish_vault(VaultChange::Replaced);
        self.vault_status().map(Response::Vault)
    }

    fn sync(&self) -> Result<Response, DaemonError> {
        self.require_state(VaultState::Unlocked, "sync")?;
        thread::sleep(Duration::from_millis(self.scenario.sync_ms));
        if let Some(problem) = &self.scenario.sync_problem {
            self.publish_vault(VaultChange::SyncFailed);
            return Err(DaemonError::Refused(ControlError::new(
                ErrorCode::Failed,
                problem.clone(),
            )));
        }
        self.set_vault(|vault, synced_at| {
            vault.sync_problem = None;
            *synced_at = Some(Instant::now());
        });
        self.publish_vault(VaultChange::Replaced);
        self.vault_status().map(Response::Vault)
    }

    fn lock_keys(&self, name: Option<&str>) -> Result<Response, DaemonError> {
        let mut state = self.state();
        if let Some(name) = name
            && !state.keys.iter().any(|key| key.name == name)
        {
            let known: Vec<&str> = state.keys.iter().map(|key| key.name.as_str()).collect();
            return Err(refusal(
                ErrorCode::UnknownKey,
                format!("(key): expected one of: {} | received: {name:?}", known.join(", ")),
            ));
        }
        let mut locked = 0;
        for key in &mut state.keys {
            if name.is_none_or(|name| key.name == name)
                && matches!(key.state, SshKeyState::Unlocked { .. })
            {
                key.state = SshKeyState::Locked;
                locked += 1;
            }
        }
        drop(state);
        if locked > 0 {
            self.publish(&Event::SshKeys);
        }
        Ok(Response::SshLocked { locked })
    }

    /// Unlocks the key `name` as if the passphrase had been typed in the agent's dialog,
    /// for the time its policy's `retain` names.
    fn unlock_key(&self, name: &str) -> Result<Response, DaemonError> {
        let mut state = self.state();
        let known: Vec<String> = state.keys.iter().map(|key| key.name.clone()).collect();
        let Some(key) = state.keys.iter_mut().find(|key| key.name == name) else {
            return Err(refusal(
                ErrorCode::UnknownKey,
                format!("(key): expected one of: {} | received: {name:?}", known.join(", ")),
            ));
        };
        if let SshKeyState::Unlocked { remaining_seconds } = key.state {
            return Ok(Response::SshUnlocked {
                key: name.to_owned(),
                already: true,
                remaining_seconds,
            });
        }
        if key.passphrase == Some(false) {
            return Err(refusal(
                ErrorCode::NotAllowed,
                format!(
                    "(ssh-unlock {name}): expected a key file with a passphrase | received: \
                     one without, which needs no unlock"
                ),
            ));
        }
        let remaining_seconds = retained_seconds(&key.policy.retain);
        // The dialog takes its time; the state stays readable meanwhile.
        drop(state);
        self.answer_dialog();
        let mut state = self.state();
        if let Some(key) = state.keys.iter_mut().find(|key| key.name == name) {
            key.state = SshKeyState::Unlocked { remaining_seconds };
        }
        drop(state);
        self.publish(&Event::SshKeys);
        Ok(Response::SshUnlocked { key: name.to_owned(), already: false, remaining_seconds })
    }

    fn items(&self, search: Option<&str>) -> Result<Response, DaemonError> {
        self.require_state(VaultState::Unlocked, "list its items")?;
        let state = self.state();
        let search = search.map(str::to_lowercase).filter(|search| !search.is_empty());
        let mut items: Vec<VaultItem> = state
            .items
            .iter()
            .filter(|item| {
                search.as_ref().is_none_or(|search| {
                    std::iter::once(&item.name)
                        .chain(&item.subtitle)
                        .chain(&item.uris)
                        .any(|text| text.to_lowercase().contains(search))
                })
            })
            .cloned()
            .collect();
        items.sort_by(|one, other| {
            (one.name.to_lowercase(), &one.id).cmp(&(other.name.to_lowercase(), &other.id))
        });
        Ok(Response::VaultItems { items })
    }

    fn field(
        &self,
        asked_item: &str,
        asked_field: &str,
        prompt: bool,
    ) -> Result<Response, DaemonError> {
        self.require_state(VaultState::Unlocked, "read a field")?;
        let item = {
            let state = self.state();
            let lowered = asked_item.to_lowercase();
            state
                .items
                .iter()
                .find(|item| item.id == asked_item || item.name.to_lowercase() == lowered)
                .cloned()
        };
        let Some(item) = item else {
            return Err(refusal_for(
                ErrorCode::Failed,
                "unknown-item",
                format!(
                    "(vault item {asked_item:?}): expected an item of the vault | received: none of that id or name"
                ),
            ));
        };
        let Some(spec) = fields_of(item.item_type).iter().find(|spec| spec.name == asked_field)
        else {
            return Err(refusal_for(
                ErrorCode::Failed,
                "unknown-field",
                format!(
                    "(vault item {:?}): expected one of its fields | received: {asked_field:?}",
                    item.name
                ),
            ));
        };
        let stored =
            self.state().secrets.get(&item.id).and_then(|fields| fields.get(asked_field)).cloned();
        let (value, seconds_remaining) = match (spec.source, asked_field) {
            (FieldSource::Subtitle, _) => (item.subtitle.clone(), None),
            (FieldSource::Uris, _) => {
                (Some(item.uris.join("\n")).filter(|uris| !uris.is_empty()), None)
            }
            (FieldSource::Daemon, "totp") => match stored {
                Some(seed) => {
                    let (code, remaining) = made_up_totp(&seed, unix_seconds());
                    (Some(code), Some(remaining))
                }
                None => (None, None),
            },
            (FieldSource::Daemon, "password") if self.scenario.generated_items.is_some() => {
                (Some(format!("generated-{}", item.id)), None)
            }
            (FieldSource::Daemon, _) => (stored, None),
        };
        // As the daemon does: a field with nothing in it is refused before any dialog.
        let Some(value) = value else {
            return Err(refusal_for(
                ErrorCode::Failed,
                "field-absent",
                format!(
                    "(vault item {:?}): expected a value in {asked_field} | received: none stored",
                    item.name
                ),
            ));
        };
        // As the daemon decides: its own window needs no dialog for `confirm`, and a
        // request that may not prompt is refused where a dialog would open.
        let gate = self.scenario.gate.as_deref().unwrap_or("confirm");
        let dialog =
            spec.secret && gate != "none" && !(gate == "confirm" && self.scenario.as_window);
        if dialog && !prompt {
            return Err(refusal_for(
                ErrorCode::NotApproved,
                "not-asked",
                "(vault get): expected a field released without a dialog | received: one that needs the dialog, and the request asked for none",
            ));
        }
        if dialog {
            self.answer_dialog();
            if self.scenario.deny_fields.iter().any(|denied| denied == asked_field) {
                return Err(refusal_for(
                    ErrorCode::NotApproved,
                    "user-denied",
                    "(vault get): expected an approval in the dialog | received: the dialog was denied",
                ));
            }
        }
        Ok(Response::VaultField(VaultFieldValue {
            item: item.name,
            item_id: item.id,
            field: asked_field.to_owned(),
            value: SecretText::new(value),
            seconds_remaining,
        }))
    }

    fn status(&self) -> Response {
        let vault = self.vault_status().ok();
        let state = self.state();
        let mut status = state.status.clone();
        status.uptime_seconds = state.started.elapsed().as_secs();
        status.keys = u32::try_from(state.keys.len()).unwrap_or(u32::MAX);
        status.unlocked_keys = u32::try_from(
            state
                .keys
                .iter()
                .filter(|key| matches!(key.state, SshKeyState::Unlocked { .. }))
                .count(),
        )
        .unwrap_or(u32::MAX);
        status.vault = vault;
        Response::Status(Box::new(status))
    }
}

/// One subscription to a [`FixtureDaemon`]. It ends when the daemon stops.
struct FixtureEventFeed {
    events: Receiver<Event>,
    window: bool,
}

impl EventFeed for FixtureEventFeed {
    fn is_window(&self) -> bool {
        self.window
    }

    fn next_event(&mut self) -> Result<Option<Event>, DaemonError> {
        Ok(self.events.recv().ok())
    }
}

impl FixtureDaemon {
    /// Fails as a missing agent does, when the scenario has none.
    fn require_agent(&self) -> Result<(), DaemonError> {
        if !self.scenario.absent {
            return Ok(());
        }
        // Where the agent of the fixtures' user, ana, would listen.
        let endpoint = if cfg!(windows) {
            r"\\.\pipe\chaveiro-ana-control"
        } else {
            "/run/user/1000/chaveiro/control.sock"
        };
        Err(DaemonError::NotRunning { endpoint: endpoint.to_owned() })
    }
}

impl Daemon for FixtureDaemon {
    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
        self.require_agent()?;
        if self.scenario.without_events {
            return Err(refusal(
                ErrorCode::UnknownRequest,
                "(control request): expected one this daemon knows | received: \"watch\"",
            ));
        }
        let (sender, events) = mpsc::channel();
        self.state().subscribers.push(sender);
        Ok(Box::new(FixtureEventFeed { events, window: self.scenario.as_window }))
    }

    fn call(&self, request: &Request) -> Result<Response, DaemonError> {
        self.require_agent()?;
        match request {
            Request::Status => Ok(self.status()),
            Request::SshKeys => {
                let mut keys = self.state().keys.clone();
                if self.scenario.without_events {
                    // Older than the field: it says nothing of a passphrase.
                    for key in &mut keys {
                        key.passphrase = None;
                    }
                }
                Ok(Response::SshKeys { keys })
            }
            Request::SshLock { key } => self.lock_keys(key.as_deref()),
            Request::SshUnlock { key, .. } => self.unlock_key(key),
            Request::Reload => {
                let keys = u32::try_from(self.state().keys.len()).unwrap_or(u32::MAX);
                self.publish(&Event::Reloaded);
                Ok(Response::Reloaded { keys, problems: Vec::new() })
            }
            Request::AuditTail { .. } => Ok(Response::AuditTail { records: Vec::new() }),
            Request::VaultStatus => self.vault_status().map(Response::Vault),
            Request::VaultUnlock => self.unlock(),
            Request::VaultLock => {
                self.require_state(VaultState::Locked, "lock")?;
                self.set_vault(|vault, _| vault.state = VaultState::Locked);
                self.publish_vault(VaultChange::Locked);
                self.vault_status().map(Response::Vault)
            }
            Request::VaultLogin { email, .. } => self.login(email.as_deref()),
            Request::VaultLogout => {
                self.set_vault(|vault, synced_at| {
                    vault.state = VaultState::LoggedOut;
                    vault.account = None;
                    *synced_at = None;
                });
                self.publish_vault(VaultChange::Replaced);
                self.vault_status().map(Response::Vault)
            }
            Request::VaultSync => self.sync(),
            Request::VaultItems { search, .. } => self.items(search.as_deref()),
            Request::VaultGet { item, field, prompt } => self.field(item, field, *prompt),
            Request::Stop => {
                // The daemon says it ends, then its connections close.
                self.publish(&Event::Stopping);
                self.state().subscribers.clear();
                Ok(Response::Stopping)
            }
            // The window asking is the only window a fixture has: it comes to the front.
            Request::OpenWindow => {
                if self.scenario.as_window {
                    self.publish(&Event::Raise);
                }
                Ok(Response::WindowOpened { already: true })
            }
            // A subscription takes a connection of its own, which a call does not have.
            Request::Watch => Err(refusal(
                ErrorCode::Failed,
                "(watch): expected it on a connection of its own | received: it as a call",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scenarios committed with the crate.
    fn scenario_directory(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name)
    }

    fn open(name: &str) -> FixtureDaemon {
        match FixtureDaemon::open(&scenario_directory(name)) {
            Ok(daemon) => daemon,
            Err(message) => panic!("(fixture {name}): expected it to open | received: {message}"),
        }
    }

    /// A daemon over the standard vault whose dialogs answer at once.
    fn quick(scenario: Scenario) -> FixtureDaemon {
        let daemon = open("vault");
        FixtureDaemon { scenario: Scenario { dialog_ms: 0, sync_ms: 0, ..scenario }, ..daemon }
    }

    fn vault_state(daemon: &FixtureDaemon) -> VaultState {
        match daemon.call(&Request::VaultStatus) {
            Ok(Response::Vault(vault)) => vault.state,
            other => panic!("expected a vault | received: {other:?}"),
        }
    }

    #[test]
    fn every_committed_scenario_opens() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
        let mut count = 0;
        for entry in fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                FixtureDaemon::open(&path).unwrap_or_else(|message| panic!("{message}"));
                count += 1;
            }
        }
        assert!(count >= 6, "(fixtures): expected at least six scenarios | received: {count}");
    }

    #[test]
    fn the_standard_vault_is_realistic() {
        let daemon = open("vault");
        let Ok(Response::VaultItems { items }) =
            daemon.call(&Request::VaultItems { search: None, prompt: true })
        else {
            panic!("expected items");
        };
        assert!((35..=50).contains(&items.len()), "received: {} items", items.len());
        for item_type in [
            VaultItemType::Login,
            VaultItemType::SecureNote,
            VaultItemType::Card,
            VaultItemType::Identity,
            VaultItemType::SshKey,
            VaultItemType::BankAccount,
            VaultItemType::DriversLicense,
            VaultItemType::Passport,
        ] {
            assert!(
                items.iter().any(|item| item.item_type == item_type),
                "(items.json): expected an item of type {item_type:?} | received: none"
            );
        }
        let Ok(Response::SshKeys { keys }) = daemon.call(&Request::SshKeys) else {
            panic!("expected keys");
        };
        assert!(keys.iter().any(|key| key.state == SshKeyState::Locked));
        assert!(keys.iter().any(|key| matches!(key.state, SshKeyState::Unlocked { .. })));
    }

    #[test]
    fn a_missing_scenario_file_is_named() {
        let error = FixtureDaemon::open(&scenario_directory("no-such-scenario")).unwrap_err();
        assert!(error.contains("fixture.json): expected a readable fixture file"), "{error}");
    }

    #[test]
    fn variants_change_the_vault_state() {
        assert_eq!(vault_state(&open("locked")), VaultState::Locked);
        assert_eq!(vault_state(&open("logged-out")), VaultState::LoggedOut);
        let Ok(Response::Vault(vault)) = open("sync-problem").call(&Request::VaultStatus) else {
            panic!("expected a vault");
        };
        assert!(vault.sync_problem.is_some(), "received: {vault:?}");
        assert!(matches!(
            open("absent").call(&Request::Status),
            Err(DaemonError::NotRunning { .. })
        ));
    }

    #[test]
    fn the_large_scenario_makes_up_five_thousand_items() {
        let Ok(Response::VaultItems { items }) =
            open("large").call(&Request::VaultItems { search: None, prompt: true })
        else {
            panic!("expected items");
        };
        assert_eq!(items.len(), 5000);
        let ids: std::collections::HashSet<&str> =
            items.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(ids.len(), 5000, "(generated items): expected unique ids");
    }

    #[test]
    fn lock_unlock_and_sync_change_the_session_state() {
        let daemon = quick(Scenario::default());
        assert_eq!(vault_state(&daemon), VaultState::Unlocked);
        daemon.call(&Request::VaultLock).unwrap();
        assert_eq!(vault_state(&daemon), VaultState::Locked);
        assert!(matches!(
            daemon.call(&Request::VaultSync),
            Err(DaemonError::Refused(ControlError { code: ErrorCode::VaultLocked, .. }))
        ));
        daemon.call(&Request::VaultUnlock).unwrap();
        assert_eq!(vault_state(&daemon), VaultState::Unlocked);
        let Ok(Response::Vault(vault)) = daemon.call(&Request::VaultSync) else {
            panic!("expected a vault");
        };
        assert_eq!(vault.synced_seconds_ago, Some(0));
        daemon.call(&Request::VaultLogout).unwrap();
        assert_eq!(vault_state(&daemon), VaultState::LoggedOut);
    }

    #[test]
    fn a_login_without_an_email_is_refused_as_the_daemon_refuses_it() {
        let daemon = open("logged-out");
        let daemon = FixtureDaemon {
            scenario: Scenario { dialog_ms: 0, ..daemon.scenario.clone() },
            ..daemon
        };
        let refused = daemon.call(&Request::VaultLogin { email: None, accept_kdf_change: false });
        assert!(
            matches!(
                &refused,
                Err(DaemonError::Refused(ControlError { code: ErrorCode::Malformed, .. }))
            ),
            "received: {refused:?}"
        );
        let Ok(Response::Vault(vault)) = daemon.call(&Request::VaultLogin {
            email: Some("ana@example.com".into()),
            accept_kdf_change: false,
        }) else {
            panic!("expected a vault");
        };
        assert_eq!(
            (vault.state, vault.account.as_deref()),
            (VaultState::Unlocked, Some("ana@example.com"))
        );
    }

    #[test]
    fn fields_follow_the_gate_and_the_stored_values() {
        let daemon = quick(Scenario { deny_fields: vec!["notes".into()], ..Scenario::default() });
        let get = |field: &str| {
            daemon.call(&Request::VaultGet {
                item: "GitHub".into(),
                field: field.into(),
                prompt: true,
            })
        };
        let Ok(Response::VaultField(password)) = get("password") else {
            panic!("expected a password");
        };
        assert!(!password.value.expose().is_empty());
        let Ok(Response::VaultField(code)) = get("totp") else {
            panic!("expected a code");
        };
        assert_eq!(code.value.expose().len(), 6);
        assert!(code.seconds_remaining.is_some_and(|seconds| (1..=30).contains(&seconds)));
        assert!(matches!(
            get("notes"),
            Err(DaemonError::Refused(ControlError { code: ErrorCode::NotApproved, .. }))
        ));
        let Err(DaemonError::Refused(unknown)) = get("card-code") else {
            panic!("expected a refusal");
        };
        assert!(unknown.message.contains("expected one of its fields"), "{unknown}");
    }

    #[test]
    fn an_absent_value_is_refused_as_none_stored_before_the_dialog() {
        // A dialog of an hour: reaching it would hang the test.
        let daemon = FixtureDaemon {
            scenario: Scenario { dialog_ms: 3_600_000, ..Scenario::default() },
            ..open("vault")
        };
        let Err(DaemonError::Refused(absent)) = daemon.call(&Request::VaultGet {
            item: "Home router".into(),
            field: "totp".into(),
            prompt: true,
        }) else {
            panic!("expected a refusal");
        };
        assert!(absent.message.ends_with("received: none stored"), "{absent}");
        assert_eq!(absent.reason.as_deref(), Some("field-absent"));
    }

    #[test]
    fn a_field_that_needs_the_dialog_is_refused_without_a_prompt_except_to_the_window() {
        let get_code = |daemon: &FixtureDaemon| {
            daemon.call(&Request::VaultGet {
                item: "GitHub".into(),
                field: "totp".into(),
                prompt: false,
            })
        };
        // A dialog of an hour: reaching it would hang the test.
        let slow = |as_window| Scenario { dialog_ms: 3_600_000, as_window, ..Scenario::default() };
        let ordinary = FixtureDaemon { scenario: slow(false), ..open("vault") };
        let Err(DaemonError::Refused(refused)) = get_code(&ordinary) else {
            panic!("(no prompt, confirm gate): expected a refusal");
        };
        assert_eq!(
            (refused.code, refused.reason.as_deref()),
            (ErrorCode::NotApproved, Some("not-asked"))
        );
        let window = FixtureDaemon { scenario: slow(true), ..open("vault") };
        assert!(
            matches!(get_code(&window), Ok(Response::VaultField(_))),
            "(the daemon's window, confirm gate): expected the code without a dialog"
        );
    }

    #[test]
    fn items_list_their_filled_fields_and_the_status_its_settings() {
        let daemon = quick(Scenario {
            configured_email: Some("ana@example.com".into()),
            clipboard_clear_seconds: Some(45),
            ..Scenario::default()
        });
        let Ok(Response::VaultItems { items }) =
            daemon.call(&Request::VaultItems { search: Some("Home router".into()), prompt: true })
        else {
            panic!("expected items");
        };
        let router = items.first().and_then(|item| item.filled_fields.clone());
        assert_eq!(
            router.as_deref(),
            Some(["username", "password", "uri", "notes"].map(str::to_owned).as_slice()),
            "(Home router): expected every field but the one-time code"
        );
        let Ok(Response::Vault(vault)) = daemon.call(&Request::VaultStatus) else {
            panic!("expected a vault");
        };
        assert_eq!(
            (
                vault.configured_email.as_deref(),
                vault.cli_gate.as_deref(),
                vault.clipboard_clear_seconds
            ),
            (Some("ana@example.com"), Some("confirm"), Some(45))
        );
        let Ok(Response::Vault(old)) = open("old-agent").call(&Request::VaultStatus) else {
            panic!("expected a vault");
        };
        assert_eq!((old.cli_gate, old.clipboard_clear_seconds), (None, None));

        let adjusted = FixtureDaemon::with_scenario(&scenario_directory("vault"), |scenario| {
            scenario.gate = Some("none".into());
        })
        .unwrap_or_else(|message| panic!("{message}"));
        let Ok(Response::Vault(vault)) = adjusted.call(&Request::VaultStatus) else {
            panic!("expected a vault");
        };
        assert_eq!(
            vault.cli_gate.as_deref(),
            Some("none"),
            "(adjusted scenario): expected its gate"
        );
    }

    #[test]
    fn ssh_lock_locks_one_key_or_all_and_names_an_unknown_one() {
        let daemon = quick(Scenario::default());
        let Ok(Response::SshLocked { locked }) = daemon.call(&Request::SshLock { key: None })
        else {
            panic!("expected a count");
        };
        assert!(locked >= 1);
        assert_eq!(
            daemon.call(&Request::SshLock { key: None }),
            Ok(Response::SshLocked { locked: 0 })
        );
        let Err(DaemonError::Refused(unknown)) =
            daemon.call(&Request::SshLock { key: Some("nope".into()) })
        else {
            panic!("expected a refusal");
        };
        assert!(unknown.message.ends_with("received: \"nope\""), "{unknown}");
    }

    #[test]
    fn ssh_unlock_unlocks_a_locked_key_once_and_names_an_unknown_one() {
        let daemon = quick(Scenario::default());
        daemon.call(&Request::SshLock { key: None }).unwrap();
        let Ok(Response::SshKeys { keys }) = daemon.call(&Request::SshKeys) else {
            panic!("expected the keys");
        };
        let name = keys[0].name.clone();
        let unlock = Request::SshUnlock { key: name.clone(), keep_for: None };

        assert_eq!(
            daemon.call(&unlock),
            Ok(Response::SshUnlocked {
                key: name.clone(),
                already: false,
                remaining_seconds: Some(28_800)
            })
        );
        assert_eq!(
            daemon.call(&unlock),
            Ok(Response::SshUnlocked { key: name, already: true, remaining_seconds: Some(28_800) })
        );
        let Err(DaemonError::Refused(unknown)) =
            daemon.call(&Request::SshUnlock { key: "nope".into(), keep_for: None })
        else {
            panic!("expected a refusal");
        };
        assert!(unknown.message.ends_with("received: \"nope\""), "{unknown}");
    }

    #[test]
    fn ssh_unlock_refuses_a_key_file_without_a_passphrase() {
        let daemon = quick(Scenario::default());
        let refused = daemon.call(&Request::SshUnlock { key: "ci-bot".into(), keep_for: None });
        let Err(DaemonError::Refused(refusal)) = refused else {
            panic!("(ci-bot, no passphrase): expected a refusal | received: {refused:?}");
        };
        assert_eq!(refusal.code, ErrorCode::NotAllowed, "{refusal}");
        assert!(refusal.message.contains("expected a key file with a passphrase"), "{refusal}");
    }

    #[test]
    fn a_watch_sent_as_a_call_is_refused() {
        let Err(DaemonError::Refused(refused)) = open("vault").call(&Request::Watch) else {
            panic!("(watch as a call): expected a refusal");
        };
        assert!(refused.message.contains("on a connection of its own"), "{refused}");
        assert_eq!(
            open("vault").call(&Request::OpenWindow),
            Ok(Response::WindowOpened { already: true })
        );
    }

    fn next_of(feed: &mut dyn EventFeed) -> Option<Event> {
        match feed.next_event() {
            Ok(event) => event,
            Err(error) => {
                panic!("(fixture events): expected an event or the end | received: {error}")
            }
        }
    }

    #[test]
    fn a_subscription_hears_each_change_and_ends_when_the_daemon_stops() {
        let daemon = quick(Scenario::default());
        let Ok(mut feed) = daemon.watch() else { panic!("(watch): expected a subscription") };
        assert!(!feed.is_window(), "(watch): expected an ordinary client by default");
        daemon.call(&Request::VaultLock).unwrap();
        daemon.call(&Request::VaultUnlock).unwrap();
        daemon.call(&Request::VaultSync).unwrap();
        daemon.call(&Request::SshLock { key: None }).unwrap();
        daemon.call(&Request::Reload).unwrap();
        // A raise is for the daemon's window only.
        daemon.call(&Request::OpenWindow).unwrap();
        daemon.call(&Request::Stop).unwrap();
        let heard: Vec<Option<Event>> = (0..7).map(|_| next_of(feed.as_mut())).collect();
        assert_eq!(
            heard,
            [
                Some(Event::Vault { change: VaultChange::Locked }),
                Some(Event::Vault { change: VaultChange::Unlocked }),
                Some(Event::Vault { change: VaultChange::Replaced }),
                Some(Event::SshKeys),
                Some(Event::Reloaded),
                Some(Event::Stopping),
                None,
            ]
        );
    }

    #[test]
    fn the_window_scenario_is_raised_and_a_failing_sync_says_so() {
        let daemon = quick(Scenario {
            as_window: true,
            sync_problem: Some("server down".into()),
            ..Scenario::default()
        });
        let Ok(mut feed) = daemon.watch() else { panic!("(watch): expected a subscription") };
        assert!(feed.is_window());
        daemon.call(&Request::OpenWindow).unwrap();
        assert!(daemon.call(&Request::VaultSync).is_err());
        assert_eq!(next_of(feed.as_mut()), Some(Event::Raise));
        assert_eq!(next_of(feed.as_mut()), Some(Event::Vault { change: VaultChange::SyncFailed }));
    }

    #[test]
    fn a_daemon_older_than_events_does_not_know_watch_and_an_absent_one_is_not_running() {
        let old = quick(Scenario { without_events: true, ..Scenario::default() });
        match old.watch() {
            Err(DaemonError::Refused(refusal)) => {
                assert_eq!(refusal.code, ErrorCode::UnknownRequest);
            }
            Err(other) => panic!("(watch): expected UnknownRequest | received: {other:?}"),
            Ok(_) => panic!("(watch): expected UnknownRequest | received: a subscription"),
        }
        assert!(matches!(open("absent").watch(), Err(DaemonError::NotRunning { .. })));
        let Ok(Response::SshKeys { keys }) = old.call(&Request::SshKeys) else {
            panic!("(old daemon): expected the keys");
        };
        let said: Vec<Option<bool>> = keys.iter().map(|key| key.passphrase).collect();
        assert!(
            said.iter().all(Option::is_none),
            "(old daemon passphrase): expected none | received: {said:?}"
        );
    }

    #[test]
    fn a_retention_reads_as_seconds_or_none() {
        assert_eq!(retained_seconds("8h"), Some(28_800));
        assert_eq!(retained_seconds("15m"), Some(900));
        assert_eq!(retained_seconds("30s"), Some(30));
        assert_eq!(retained_seconds("session"), None);
        assert_eq!(retained_seconds("h"), None);
        assert_eq!(retained_seconds(""), None);
    }

    #[test]
    fn made_up_codes_last_thirty_seconds() {
        let (first, remaining) = made_up_totp("seed", 60);
        assert_eq!(remaining, 30);
        assert_eq!(made_up_totp("seed", 89).0, first);
        assert_eq!(made_up_totp("seed", 89).1, 1);
        assert_ne!(made_up_totp("seed", 90).0, first);
    }
}
