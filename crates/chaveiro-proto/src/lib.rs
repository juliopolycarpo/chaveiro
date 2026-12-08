// SPDX-License-Identifier: GPL-3.0-or-later

//! The control channel between the chaveiro daemon and its clients, the CLI and the GUI.
//!
//! A client connects to the daemon's control endpoint and sends requests, one JSON line
//! each; the daemon answers each with one JSON line, in order:
//!
//! ```text
//! -> {"version":1,"request":"ssh-lock","key":"work"}
//! <- {"response":"ssh-locked","locked":1}
//! ```
//!
//! Every request carries the protocol version. A daemon that speaks another version
//! answers with an [`ErrorCode::UnsupportedVersion`] error that names both, so an old
//! client beside a new daemon says what to update instead of failing on a missing field.
//! A request added without a change of version is one an older daemon answers with
//! [`ErrorCode::UnknownRequest`]: a client that sends it says the daemon is older.
//!
//! The transport (a Unix socket or a named pipe that only the user can open) is not part
//! of this crate: [`Client`] and the server functions work on any byte stream.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};

pub use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditProcess, AuditRecord};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The version this crate speaks.
pub const PROTOCOL_VERSION: u32 = 1;

/// The longest request line the daemon reads.
pub const MAX_REQUEST_LENGTH: usize = 64 * 1024;

/// The longest response line a client reads. A vault of a few thousand items fits.
pub const MAX_RESPONSE_LENGTH: usize = 16 * 1024 * 1024;

/// What a client asks of the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "kebab-case")]
pub enum Request {
    /// How the daemon is doing.
    Status,
    /// The SSH keys, each with its state and policy.
    SshKeys,
    /// Locks one SSH key, or all of them.
    SshLock {
        /// The configured name of the key. `None` locks every key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    /// Reads the configuration and the keys again.
    Reload,
    /// The newest records of the audit log, oldest first.
    AuditTail {
        /// How many records at most.
        limit: u32,
    },
    /// How the vault is doing.
    VaultStatus,
    /// Unlocks the vault. The daemon asks the user for the master password in a dialog of
    /// its own: the password never travels over this channel. The answer comes when the
    /// dialog ends.
    VaultUnlock,
    /// Locks the vault, and with it every SSH key it holds.
    VaultLock,
    /// Logs in to the vault's account on this device: the vault is downloaded and
    /// unlocked. The daemon asks for the master password, and for a code when the server
    /// wants one, in dialogs of its own. The answer comes when they end.
    VaultLogin {
        /// The account. `None` takes the one of the configuration, or the one this device
        /// already holds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        /// Go on when the server offers weaker key derivation settings than this device
        /// knows for the account, or other ones. Only for an account whose settings were
        /// changed on purpose: a server that lies about them gets a password hash that is
        /// cheaper to guess.
        #[serde(default, skip_serializing_if = "is_false")]
        accept_kdf_change: bool,
    },
    /// Removes the account from this device: its offline copy and its session.
    VaultLogout,
    /// Brings the vault from the server now. The daemon also does it by itself, after
    /// each unlock and at an interval. The vault has to be unlocked.
    VaultSync,
    /// The items of the vault, without the deleted ones and without any secret. A locked
    /// vault is unlocked first: the daemon asks for the master password in its dialog.
    VaultItems {
        /// Only the items whose name, subtitle or one of whose URIs contains this text,
        /// in any case.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        search: Option<String>,
    },
    /// One field of one item. A secret field is released as `[vault].cli_gate` says; a
    /// locked vault asks for the master password instead, and typing it is the approval.
    VaultGet {
        /// The item's id, the first [`SHORT_ITEM_ID_LENGTH`] or more characters of it, or
        /// the item's name in any case.
        item: String,
        /// `password`, `totp`, `notes` and the like, or the name of a custom field.
        field: String,
    },
    /// Locks every key and ends the daemon.
    Stop,
}

impl Request {
    /// The name of the request on the wire.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::SshKeys => "ssh-keys",
            Self::SshLock { .. } => "ssh-lock",
            Self::Reload => "reload",
            Self::AuditTail { .. } => "audit-tail",
            Self::VaultStatus => "vault-status",
            Self::VaultUnlock => "vault-unlock",
            Self::VaultLock => "vault-lock",
            Self::VaultLogin { .. } => "vault-login",
            Self::VaultLogout => "vault-logout",
            Self::VaultSync => "vault-sync",
            Self::VaultItems { .. } => "vault-items",
            Self::VaultGet { .. } => "vault-get",
            Self::Stop => "stop",
        }
    }
}

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "kebab-case")]
pub enum Response {
    /// Answer to [`Request::Status`]. Boxed: it is several times the size of the others.
    Status(Box<DaemonStatus>),
    /// Answer to [`Request::SshKeys`].
    SshKeys {
        /// The keys, in the order `ssh` is offered them.
        keys: Vec<SshKey>,
    },
    /// Answer to [`Request::SshLock`].
    SshLocked {
        /// How many keys were unlocked and are now locked.
        locked: u32,
    },
    /// Answer to [`Request::Reload`].
    Reloaded {
        /// How many keys are served now.
        keys: u32,
        /// Keys of the configuration that are not served, and why.
        problems: Vec<Problem>,
    },
    /// Answer to [`Request::AuditTail`].
    AuditTail {
        /// The records, oldest first.
        records: Vec<AuditRecord>,
    },
    /// Answer to the vault requests that change or show its state: the vault as the
    /// request left it.
    Vault(VaultStatus),
    /// Answer to [`Request::VaultItems`].
    VaultItems {
        /// The items, by name.
        items: Vec<VaultItem>,
    },
    /// Answer to [`Request::VaultGet`].
    VaultField(VaultFieldValue),
    /// Answer to [`Request::Stop`]. The daemon ends after sending it.
    Stopping,
    /// The request was not carried out.
    Error(ControlError),
}

/// Why a request was not carried out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlError {
    /// The kind of failure, for programs.
    pub code: ErrorCode,
    /// The failure in words, for people. It names the invalid value and what was expected.
    pub message: String,
}

impl ControlError {
    /// An error of kind `code`.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ControlError {}

/// The kinds of failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// The request carries a protocol version the daemon does not speak.
    UnsupportedVersion,
    /// The daemon does not know the request.
    UnknownRequest,
    /// The request is not a JSON object of the expected shape.
    Malformed,
    /// No SSH key has the given name.
    UnknownKey,
    /// The configuration has problems; the daemon keeps the one it had.
    InvalidConfiguration,
    /// The daemon has no vault: the configuration names none, or it could not be opened.
    NoVault,
    /// The vault's account is not logged in on this device.
    VaultLoggedOut,
    /// The request needs an unlocked vault, and the vault is locked.
    VaultLocked,
    /// The user did not approve: the dialog was denied, timed out or could not be shown,
    /// or the secret was wrong too often.
    NotApproved,
    /// A login met key derivation settings it refuses unless told to accept the change.
    KdfChanged,
    /// The daemon tried and failed.
    Failed,
    /// A code from a newer daemon.
    #[serde(other)]
    Other,
}

/// Answer to [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// The daemon's version.
    pub version: String,
    /// Its process id.
    pub pid: u32,
    /// When it started, RFC 3339 in UTC.
    pub started: String,
    /// Seconds since it started.
    pub uptime_seconds: u64,
    /// The configuration file it reads.
    pub config_file: String,
    /// Where `ssh` reaches it: a socket path or a pipe name.
    pub agent_endpoint: String,
    /// The same endpoint in the form `IdentityAgent` takes.
    pub identity_agent: String,
    /// The endpoint for clients inside WSL. Windows only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl_endpoint: Option<String>,
    /// The program that asks the user.
    pub prompter: String,
    /// Whether that program can be started and has a session to show a dialog in.
    pub prompter_available: bool,
    /// How many SSH keys are served.
    pub keys: u32,
    /// How many of them are unlocked.
    pub unlocked_keys: u32,
    /// The measures that protect the daemon's own process, by name: `not_dumpable`,
    /// `process_access_restricted` and so on. Empty when none is in effect.
    #[serde(default)]
    pub hardening: Vec<String>,
    /// The vault, when the daemon has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultStatus>,
    /// What does not work: keys of the configuration that are not served, hardening
    /// measures that did not apply, secrets that could not be kept out of swap.
    pub problems: Vec<Problem>,
}

/// The vault as the daemon holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    /// The server the vault lives on.
    pub server: String,
    /// Logged out, locked or unlocked.
    pub state: VaultState,
    /// The account, usually an email address. Absent while logged out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// True when the server wants a new login before it syncs again. What is on this
    /// device stays usable.
    #[serde(default)]
    pub login_required: bool,
    /// Why the account is logged out, when the daemon knows more than "nobody logged in".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// How many SSH keys of the vault the daemon serves.
    pub ssh_keys: u32,
    /// Seconds since the copy on this device came from the server: the login or the
    /// latest sync. Absent while logged out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_seconds_ago: Option<u64>,
    /// Why the latest sync brought nothing, when it did not. What is on this device
    /// stays usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// What it takes to read the vault's secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultState {
    /// No account on this device: a login comes first.
    LoggedOut,
    /// The master password.
    Locked,
    /// Nothing more.
    Unlocked,
}

/// How many characters of an item id a list shows. [`Request::VaultGet`] takes an id
/// that long, or longer, when it begins one item's id only.
pub const SHORT_ITEM_ID_LENGTH: usize = 8;

/// One item of the vault, without its secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    /// The item's id.
    pub id: String,
    /// The item's name. Empty when it did not decrypt.
    pub name: String,
    /// What kind of item it is.
    #[serde(rename = "type")]
    pub item_type: VaultItemType,
    /// A second line for lists: a login's user name, a card's brand and last digits, an
    /// identity's name, an SSH key's fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    /// A login's URIs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
}

/// The kinds of vault items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultItemType {
    /// A login: user name, password, URIs, TOTP.
    Login,
    /// Notes only.
    SecureNote,
    /// A payment card.
    Card,
    /// A person's details.
    Identity,
    /// An SSH key.
    SshKey,
    /// A bank account.
    BankAccount,
    /// A driver's licence.
    DriversLicense,
    /// A passport.
    Passport,
    /// A kind this version does not know.
    #[serde(other)]
    Other,
}

/// One field of an item, as [`Request::VaultGet`] released it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFieldValue {
    /// The item's name.
    pub item: String,
    /// The item's id.
    pub item_id: String,
    /// The field, as the daemon names it: `password`, `totp`, or a custom field's name.
    pub field: String,
    /// The value. For `totp`, the current code.
    pub value: SecretText,
    /// For `totp`: how many seconds the code stays valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_remaining: Option<u32>,
}

/// A secret value on its way to the client: a password, a code, a card number.
///
/// The buffer is wiped when the value is dropped, and `Debug` never prints it. The JSON
/// line it travels in is wiped by the framing of this crate; copies the JSON parser makes
/// along the way are out of its reach.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretText(String);

impl SecretText {
    /// Wraps `value`.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// The secret text.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(<redacted>)")
    }
}

/// Something that does not work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// What it is about: a key name, or `hardening`.
    pub subject: String,
    /// What is wrong.
    pub message: String,
}

/// One SSH key the daemon serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKey {
    /// The configured name.
    pub name: String,
    /// `SHA256:...` fingerprint.
    pub fingerprint: String,
    /// The algorithm in words: `ED25519`, `ECDSA P-256`, `RSA 3072`.
    pub algorithm: String,
    /// The public key as a line for `authorized_keys`.
    pub public_key: String,
    /// Where the private half lives.
    pub source: SshKeySource,
    /// Locked or unlocked.
    #[serde(flatten)]
    pub state: SshKeyState,
    /// The policy in effect.
    pub policy: SshKeyPolicy,
}

/// Where the private half of a key lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshKeySource {
    /// An encrypted OpenSSH file on this device.
    File,
    /// An SSH key item of the vault.
    Vault,
}

/// Whether a key is decrypted in the daemon's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SshKeyState {
    /// The secret has to be typed before the next use.
    Locked,
    /// Decrypted in memory.
    Unlocked {
        /// Seconds until the key locks itself. `None` when only a lock, a session event
        /// or the end of the daemon ends it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remaining_seconds: Option<u64>,
    },
}

/// A key's policy, each value written as the configuration file writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyPolicy {
    /// What every signature requires: `none`, `confirm`, `passphrase` or `master`.
    pub gate: String,
    /// The retention selected when the unlock dialog opens: `never`, `8h`, `session`.
    pub retain: String,
    /// The longest retention the dialog offers.
    pub max_retain: String,
    /// Session events that lock the key: `screen-lock`, `suspend`, `logout`.
    pub relock_on: Vec<String>,
    /// Where requests may come from: `local`, `wsl`, `forwarded:<host>`, `unknown`.
    pub origins: Vec<String>,
    /// Whether only a graphical prompter may approve.
    pub gui_only: bool,
    /// Whether the dialog offers "allow this process for a short time".
    pub burst: bool,
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reads one line of at most `limit` bytes, without its newline. `Ok(None)` when the
/// stream ended before a new line started. The line may carry a secret, so it is wiped
/// when dropped.
fn read_line(
    source: &mut impl BufRead,
    limit: usize,
    what: &str,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut line = Zeroizing::new(Vec::new());
    loop {
        let available = source.fill_buf()?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(invalid(format!(
                    "({what}): expected a line ending in \\n | received: end of stream after {} bytes",
                    line.len()
                )))
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.unwrap_or(available.len());
        if line.len() + take > limit {
            return Err(invalid(format!(
                "({what}): expected a line of at most {limit} bytes | received: more than {} bytes",
                line.len() + take
            )));
        }
        line.extend_from_slice(available.get(..take).unwrap_or_default());
        source.consume(take + usize::from(newline.is_some()));
        if newline.is_some() {
            return Ok(Some(line));
        }
    }
}

fn write_line<T: Serialize>(sink: &mut impl Write, message: &T) -> io::Result<()> {
    let mut line = Zeroizing::new(serde_json::to_vec(message).map_err(io::Error::other)?);
    line.push(b'\n');
    sink.write_all(&line)?;
    sink.flush()
}

/// A request as it travels: the version beside the request's own fields.
#[derive(Serialize)]
struct OutgoingRequest<'a> {
    version: u32,
    #[serde(flatten)]
    request: &'a Request,
}

/// The two fields every request has, read before the rest so that a request from another
/// version is answered with what is wrong instead of with a parse error.
#[derive(Deserialize)]
struct RequestHead {
    version: Option<u64>,
    request: Option<String>,
}

/// Writes `request` as one line.
pub fn write_request(sink: &mut impl Write, request: &Request) -> io::Result<()> {
    write_line(sink, &OutgoingRequest { version: PROTOCOL_VERSION, request })
}

/// Reads the next request.
///
/// - `Ok(None)`: the client closed the connection.
/// - `Ok(Some(Ok(request)))`: a request to carry out.
/// - `Ok(Some(Err(error)))`: a line that is not a request this daemon serves. The caller
///   answers with the error and may go on reading.
///
/// # Errors
///
/// The stream failed, or a line is longer than [`MAX_REQUEST_LENGTH`] or was cut short;
/// the connection is of no further use.
pub fn read_request(
    source: &mut impl BufRead,
) -> io::Result<Option<Result<Request, ControlError>>> {
    let Some(line) = read_line(source, MAX_REQUEST_LENGTH, "control request")? else {
        return Ok(None);
    };
    Ok(Some(decode_request(&line)))
}

fn decode_request(line: &[u8]) -> Result<Request, ControlError> {
    let malformed = |error: serde_json::Error| {
        // serde_json names a line and a column and never echoes the input.
        ControlError::new(
            ErrorCode::Malformed,
            format!(
                "(control request): expected a JSON object with \"version\" and \"request\" | received: {error}"
            ),
        )
    };
    let head: RequestHead = serde_json::from_slice(line).map_err(malformed)?;
    if head.version != Some(u64::from(PROTOCOL_VERSION)) {
        let received =
            head.version.map_or_else(|| "none".to_owned(), |version| version.to_string());
        return Err(ControlError::new(
            ErrorCode::UnsupportedVersion,
            format!(
                "(control protocol): expected version {PROTOCOL_VERSION} | received: {received}; the daemon and this program are from different chaveiro versions"
            ),
        ));
    }
    serde_json::from_slice(line).map_err(|error| match head.request {
        Some(name) if !KNOWN_REQUESTS.contains(&name.as_str()) => ControlError::new(
            ErrorCode::UnknownRequest,
            format!(
                "(control request): expected one of {} | received: {name:?}",
                KNOWN_REQUESTS.join(" | ")
            ),
        ),
        _ => malformed(error),
    })
}

/// Every request name, for the error that answers an unknown one.
const KNOWN_REQUESTS: [&str; 14] = [
    "status",
    "ssh-keys",
    "ssh-lock",
    "reload",
    "audit-tail",
    "vault-status",
    "vault-unlock",
    "vault-lock",
    "vault-login",
    "vault-logout",
    "vault-sync",
    "vault-items",
    "vault-get",
    "stop",
];

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Writes `response` as one line.
pub fn write_response(sink: &mut impl Write, response: &Response) -> io::Result<()> {
    write_line(sink, response)
}

fn read_response<T: DeserializeOwned>(source: &mut impl BufRead) -> io::Result<Option<T>> {
    let Some(line) = read_line(source, MAX_RESPONSE_LENGTH, "control response")? else {
        return Ok(None);
    };
    serde_json::from_slice(&line).map(Some).map_err(|error| {
        invalid(format!(
            "(control response): expected a response this version knows | received: {error}"
        ))
    })
}

/// Why a call did not return a result.
#[derive(Debug)]
pub enum CallError {
    /// The connection failed, or the daemon sent something this version cannot read.
    Io(io::Error),
    /// The daemon closed the connection without answering.
    Closed,
    /// The daemon answered that it did not carry the request out.
    Refused(ControlError),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Closed => f.write_str(
                "(control response): expected an answer | received: the daemon closed the connection",
            ),
            Self::Refused(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<io::Error> for CallError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// The client side of a control connection.
#[derive(Debug)]
pub struct Client<S: Read + Write> {
    stream: BufReader<S>,
}

impl<S: Read + Write> Client<S> {
    /// Speaks the protocol over `stream`.
    pub fn new(stream: S) -> Self {
        Self { stream: BufReader::new(stream) }
    }

    /// Ends the conversation and gives the stream back.
    pub fn into_inner(self) -> S {
        self.stream.into_inner()
    }

    /// Sends `request` and waits for its answer.
    ///
    /// # Errors
    ///
    /// [`CallError::Refused`] when the daemon answers with an error, so a returned
    /// [`Response`] is never [`Response::Error`].
    pub fn call(&mut self, request: &Request) -> Result<Response, CallError> {
        write_request(self.stream.get_mut(), request)?;
        match read_response(&mut self.stream)? {
            Some(Response::Error(error)) => Err(CallError::Refused(error)),
            Some(response) => Ok(response),
            None => Err(CallError::Closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome};

    use super::*;

    fn every_request() -> Vec<Request> {
        vec![
            Request::Status,
            Request::SshKeys,
            Request::SshLock { key: None },
            Request::SshLock { key: Some("work".into()) },
            Request::Reload,
            Request::AuditTail { limit: 20 },
            Request::VaultStatus,
            Request::VaultUnlock,
            Request::VaultLock,
            Request::VaultLogin { email: None, accept_kdf_change: false },
            Request::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: true },
            Request::VaultLogout,
            Request::VaultSync,
            Request::VaultItems { search: None },
            Request::VaultItems { search: Some("git".into()) },
            Request::VaultGet { item: "GitHub".into(), field: "totp".into() },
            Request::Stop,
        ]
    }

    #[test]
    fn item_requests_have_a_stable_wire_form() {
        assert_eq!(
            request_line(&Request::VaultItems { search: None }),
            "{\"version\":1,\"request\":\"vault-items\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultItems { search: Some("git".into()) }),
            "{\"version\":1,\"request\":\"vault-items\",\"search\":\"git\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultGet { item: "GitHub".into(), field: "password".into() }),
            "{\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"password\"}\n"
        );
    }

    fn sample_item() -> VaultItem {
        VaultItem {
            id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            name: "GitHub".into(),
            item_type: VaultItemType::Login,
            subtitle: Some("ana".into()),
            uris: vec!["https://github.com".into()],
        }
    }

    fn sample_field() -> VaultFieldValue {
        VaultFieldValue {
            item: "GitHub".into(),
            item_id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            field: "totp".into(),
            value: SecretText::new("492039".into()),
            seconds_remaining: Some(17),
        }
    }

    #[test]
    fn item_answers_have_a_stable_wire_form() {
        let mut line = Vec::new();
        write_response(&mut line, &Response::VaultItems { items: vec![sample_item()] }).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-items\",\"items\":[{\"id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\",\
             \"name\":\"GitHub\",\"type\":\"login\",\"subtitle\":\"ana\",\"uris\":[\"https://github.com\"]}]}\n"
        );
        let mut line = Vec::new();
        let password = VaultFieldValue {
            field: "password".into(),
            value: SecretText::new("hunter2".into()),
            seconds_remaining: None,
            ..sample_field()
        };
        write_response(&mut line, &Response::VaultField(password)).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-field\",\"item\":\"GitHub\",\"item_id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\",\
             \"field\":\"password\",\"value\":\"hunter2\"}\n"
        );
    }

    #[test]
    fn an_item_type_from_a_newer_daemon_reads_as_other() {
        let item: VaultItem =
            serde_json::from_str(r#"{"id":"1","name":"n","type":"hologram"}"#).unwrap();
        assert_eq!(
            (item.item_type, item.subtitle, item.uris),
            (VaultItemType::Other, None, vec![])
        );
    }

    #[test]
    fn a_secret_value_never_shows_in_debug_output() {
        let field = sample_field();
        assert_eq!(field.value.expose(), "492039");
        let printed = format!("{field:?}");
        assert!(!printed.contains("492039"), "received: {printed}");
        assert!(printed.contains("value: SecretText(<redacted>)"), "received: {printed}");
    }

    #[test]
    fn a_login_request_leaves_out_what_it_does_not_set() {
        assert_eq!(
            request_line(&Request::VaultLogin { email: None, accept_kdf_change: false }),
            "{\"version\":1,\"request\":\"vault-login\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultLogin {
                email: Some("ana@example.com".into()),
                accept_kdf_change: true
            }),
            "{\"version\":1,\"request\":\"vault-login\",\"email\":\"ana@example.com\",\"accept_kdf_change\":true}\n"
        );
    }

    fn sample_vault() -> VaultStatus {
        VaultStatus {
            server: "https://vault.example.com".into(),
            state: VaultState::Locked,
            account: Some("ana@example.com".into()),
            login_required: false,
            reason: None,
            ssh_keys: 2,
            synced_seconds_ago: None,
            sync_problem: None,
        }
    }

    #[test]
    fn a_vault_status_says_how_fresh_the_copy_is_only_when_it_knows() {
        let fresh = VaultStatus {
            synced_seconds_ago: Some(90),
            sync_problem: Some("offline".into()),
            ..sample_vault()
        };
        let line = serde_json::to_string(&fresh).unwrap();
        assert!(
            line.ends_with(
                "\"ssh_keys\":2,\"synced_seconds_ago\":90,\"sync_problem\":\"offline\"}"
            ),
            "received: {line}"
        );
        assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), fresh);

        // An older daemon says neither.
        let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
        let read: VaultStatus = serde_json::from_str(old).unwrap();
        assert_eq!((read.synced_seconds_ago, read.sync_problem), (None, None));
    }

    fn sample_key() -> SshKey {
        SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            public_key: "ssh-ed25519 AAAA work".into(),
            source: SshKeySource::File,
            state: SshKeyState::Unlocked { remaining_seconds: Some(120) },
            policy: SshKeyPolicy {
                gate: "confirm".into(),
                retain: "8h".into(),
                max_retain: "session".into(),
                relock_on: vec!["screen-lock".into()],
                origins: vec!["local".into(), "forwarded:[bastion]:2222".into()],
                gui_only: false,
                burst: true,
            },
        }
    }

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            version: "0.1.0".into(),
            pid: 4242,
            started: "2026-12-07T09:12:00.000Z".into(),
            uptime_seconds: 3600,
            config_file: "/home/ana/.config/chaveiro/config.toml".into(),
            agent_endpoint: "/run/user/1000/chaveiro/agent.sock".into(),
            identity_agent: "/run/user/1000/chaveiro/agent.sock".into(),
            wsl_endpoint: None,
            prompter: "/usr/bin/chaveiro-prompt".into(),
            prompter_available: true,
            keys: 2,
            unlocked_keys: 1,
            hardening: vec!["not_dumpable".into()],
            vault: Some(sample_vault()),
            problems: vec![Problem { subject: "old".into(), message: "no such file".into() }],
        }
    }

    fn every_response() -> Vec<Response> {
        vec![
            Response::Status(Box::new(sample_status())),
            Response::SshKeys { keys: vec![sample_key()] },
            Response::SshLocked { locked: 2 },
            Response::Reloaded { keys: 3, problems: Vec::new() },
            Response::AuditTail {
                records: vec![AuditRecord {
                    time: "2026-12-07T17:09:14.123Z".into(),
                    event: AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed),
                }],
            },
            Response::Vault(sample_vault()),
            Response::Vault(VaultStatus {
                state: VaultState::LoggedOut,
                account: None,
                reason: Some("the server ended the session".into()),
                ssh_keys: 0,
                ..sample_vault()
            }),
            Response::VaultItems { items: vec![sample_item()] },
            Response::VaultItems { items: Vec::new() },
            Response::VaultField(sample_field()),
            Response::Stopping,
            Response::Error(ControlError::new(ErrorCode::UnknownKey, "no key named x")),
        ]
    }

    #[test]
    fn a_vault_status_has_a_stable_wire_form() {
        let mut line = Vec::new();
        write_response(&mut line, &Response::Vault(sample_vault())).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault\",\"server\":\"https://vault.example.com\",\"state\":\"locked\",\
             \"account\":\"ana@example.com\",\"login_required\":false,\"ssh_keys\":2}\n"
        );
    }

    #[test]
    fn a_status_from_a_daemon_without_a_vault_reads_as_none() {
        let mut status = serde_json::to_value(sample_status()).unwrap();
        status.as_object_mut().unwrap().remove("vault");
        let read: DaemonStatus = serde_json::from_value(status).unwrap();
        assert_eq!(read.vault, None);
    }

    fn request_line(request: &Request) -> String {
        let mut line = Vec::new();
        write_request(&mut line, request).unwrap();
        String::from_utf8(line).unwrap()
    }

    #[test]
    fn requests_have_a_stable_wire_form() {
        assert_eq!(request_line(&Request::Status), "{\"version\":1,\"request\":\"status\"}\n");
        assert_eq!(
            request_line(&Request::SshLock { key: Some("work".into()) }),
            "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n"
        );
        assert_eq!(
            request_line(&Request::SshLock { key: None }),
            "{\"version\":1,\"request\":\"ssh-lock\"}\n"
        );
        assert_eq!(
            request_line(&Request::AuditTail { limit: 5 }),
            "{\"version\":1,\"request\":\"audit-tail\",\"limit\":5}\n"
        );
    }

    #[test]
    fn every_request_survives_the_wire_and_is_listed_as_known() {
        let requests = every_request();
        let mut wire = Vec::new();
        for request in &requests {
            write_request(&mut wire, request).unwrap();
            assert!(KNOWN_REQUESTS.contains(&request.name()), "request {}", request.name());
        }
        let mut source = Cursor::new(wire);
        for request in requests {
            assert_eq!(read_request(&mut source).unwrap(), Some(Ok(request)));
        }
        assert_eq!(read_request(&mut source).unwrap(), None);
    }

    #[test]
    fn every_response_survives_the_wire() {
        for response in every_response() {
            let mut wire = Vec::new();
            write_response(&mut wire, &response).unwrap();
            let read: Response = read_response(&mut Cursor::new(wire)).unwrap().unwrap();
            assert_eq!(read, response);
        }
    }

    #[test]
    fn key_state_sits_beside_the_other_fields_of_a_key() {
        let json = serde_json::to_string(&sample_key()).unwrap();
        assert!(json.contains(r#""state":"unlocked","remaining_seconds":120"#), "received: {json}");
        let locked = SshKey { state: SshKeyState::Locked, ..sample_key() };
        let json = serde_json::to_string(&locked).unwrap();
        assert!(json.contains(r#""state":"locked","policy""#), "received: {json}");
    }

    fn refusal(line: &str) -> ControlError {
        read_request(&mut Cursor::new(format!("{line}\n"))).unwrap().unwrap().unwrap_err()
    }

    #[test]
    fn request_of_another_version_is_refused_naming_both_versions() {
        let error = refusal(r#"{"version":2,"request":"status"}"#);
        assert_eq!(error.code, ErrorCode::UnsupportedVersion);
        assert!(error.message.contains("expected version 1 | received: 2"), "{error}");
        // A newer request the daemon does not know is still a version problem first.
        assert_eq!(
            refusal(r#"{"version":7,"request":"teleport"}"#).code,
            ErrorCode::UnsupportedVersion
        );
        let missing = refusal(r#"{"request":"status"}"#);
        assert!(missing.message.contains("received: none"), "{missing}");
    }

    #[test]
    fn unknown_request_is_refused_naming_the_known_ones() {
        let error = refusal(r#"{"version":1,"request":"teleport"}"#);
        assert_eq!(error.code, ErrorCode::UnknownRequest);
        assert!(error.message.contains("ssh-lock"), "{error}");
        assert!(error.message.contains("received: \"teleport\""), "{error}");
    }

    #[test]
    fn malformed_requests_are_refused_and_the_connection_stays_usable() {
        let lines = "not json\n[1]\n{\"version\":1}\n{\"version\":1,\"request\":\"audit-tail\"}\n{\"version\":1,\"request\":\"status\"}\n";
        let mut source = Cursor::new(lines);
        for _ in 0..4 {
            let error = read_request(&mut source).unwrap().unwrap().unwrap_err();
            assert_eq!(error.code, ErrorCode::Malformed, "{error}");
            assert!(error.message.starts_with("(control request): expected"), "{error}");
        }
        assert_eq!(read_request(&mut source).unwrap(), Some(Ok(Request::Status)));
    }

    #[test]
    fn oversized_and_truncated_lines_are_stream_errors() {
        let oversized = format!("{}\n", "x".repeat(MAX_REQUEST_LENGTH + 1));
        let error = read_request(&mut Cursor::new(oversized)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("at most 65536 bytes"), "{error}");

        let truncated = r#"{"version":1,"req"#;
        let error = read_request(&mut Cursor::new(truncated)).unwrap_err();
        assert!(error.to_string().contains("end of stream after 17 bytes"), "{error}");
    }

    #[test]
    fn line_of_exactly_the_limit_is_read() {
        let line = format!("{}\n", "x".repeat(16));
        let read = read_line(&mut Cursor::new(line), 16, "test").unwrap().unwrap();
        assert_eq!(read.len(), 16);
    }

    #[test]
    fn error_code_from_a_newer_daemon_reads_as_other() {
        let error: ControlError =
            serde_json::from_str(r#"{"code":"not-invented-yet","message":"m"}"#).unwrap();
        assert_eq!(error.code, ErrorCode::Other);
        assert_eq!(error.to_string(), "m");
        let known: ControlError =
            serde_json::from_str(r#"{"code":"vault-locked","message":"m"}"#).unwrap();
        assert_eq!(known.code, ErrorCode::VaultLocked);
    }

    /// A stream that answers every request with prepared bytes.
    struct ScriptedDaemon {
        answers: Cursor<Vec<u8>>,
        received: Vec<u8>,
    }

    impl ScriptedDaemon {
        fn answering(responses: &[Response]) -> Self {
            let mut answers = Vec::new();
            for response in responses {
                write_response(&mut answers, response).unwrap();
            }
            Self { answers: Cursor::new(answers), received: Vec::new() }
        }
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

    #[test]
    fn client_sends_the_request_and_returns_the_answer() {
        let daemon =
            ScriptedDaemon::answering(&[Response::SshLocked { locked: 1 }, Response::Stopping]);
        let mut client = Client::new(daemon);
        let first = client.call(&Request::SshLock { key: Some("work".into()) }).unwrap();
        assert_eq!(first, Response::SshLocked { locked: 1 });
        assert_eq!(client.call(&Request::Stop).unwrap(), Response::Stopping);
        let sent = String::from_utf8(client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n{\"version\":1,\"request\":\"stop\"}\n"
        );
    }

    #[test]
    fn client_turns_an_error_answer_and_a_closed_connection_into_errors() {
        let refused = ControlError::new(
            ErrorCode::UnknownKey,
            "(key): expected a served key | received: \"x\"",
        );
        let mut client =
            Client::new(ScriptedDaemon::answering(&[Response::Error(refused.clone())]));
        match client.call(&Request::SshLock { key: Some("x".into()) }) {
            Err(CallError::Refused(error)) => assert_eq!(error, refused),
            other => panic!("expected Refused | received: {other:?}"),
        }
        match client.call(&Request::Status) {
            Err(error @ CallError::Closed) => {
                assert!(error.to_string().contains("the daemon closed the connection"));
            }
            other => panic!("expected Closed | received: {other:?}"),
        }
    }

    #[test]
    fn client_reports_an_answer_it_cannot_read() {
        let daemon = ScriptedDaemon {
            answers: Cursor::new(b"{\"response\":\"hologram\"}\n".to_vec()),
            received: Vec::new(),
        };
        match Client::new(daemon).call(&Request::Status) {
            Err(CallError::Io(error)) => {
                assert!(error.to_string().starts_with("(control response): expected"), "{error}");
            }
            other => panic!("expected Io | received: {other:?}"),
        }
    }
}
