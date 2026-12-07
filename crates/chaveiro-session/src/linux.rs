// SPDX-License-Identifier: MIT OR Apache-2.0

//! Linux: logind on the system bus and the screen savers on the session bus.
//!
//! Each reachable bus gets a connection and a reader thread. The system bus carries
//! logind's `PrepareForSleep`, `PrepareForShutdown` and `SessionRemoved`, and, when this
//! process belongs to a logind session, that session's `Lock`/`Unlock` signals and
//! `LockedHint` changes. The session bus carries `ActiveChanged` from the freedesktop and
//! GNOME screen savers, which covers desktops that never set `LockedHint`.
//!
//! Dropping the monitor shuts the sockets down, which wakes each blocked reader with
//! end-of-file, and then joins the readers.

#![allow(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::SessionEvent;
use crate::dbus::{
    self, BUS_INTERFACE, BUS_NAME, BUS_PATH, BusAddress, Call, Connection, Message, MessageType,
};
use crate::delivery::Delivery;

const SYSTEM_BUS_DEFAULT: &str = "unix:path=/run/dbus/system_bus_socket";
/// How long connecting and subscribing may block on an unresponsive bus.
const SETUP_TIMEOUT: Duration = Duration::from_secs(5);

const LOGIN1: &str = "org.freedesktop.login1";
const LOGIN1_PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const SCREEN_SAVERS: [&str; 2] = ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bus {
    System,
    Session,
}

impl fmt::Display for Bus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Bus::System => "system",
            Bus::Session => "session",
        })
    }
}

/// The addresses to try for one bus, and where they came from, for error messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BusCandidates {
    pub(crate) bus: Bus,
    pub(crate) addresses: Vec<BusAddress>,
    pub(crate) source: String,
}

impl BusCandidates {
    /// `DBUS_SYSTEM_BUS_ADDRESS` when set, else the well-known socket.
    fn system(variable: Option<OsString>) -> BusCandidates {
        match variable {
            Some(value) => {
                let text = value.to_string_lossy().into_owned();
                BusCandidates {
                    bus: Bus::System,
                    addresses: BusAddress::parse_list(&text),
                    source: format!("DBUS_SYSTEM_BUS_ADDRESS={text}"),
                }
            }
            None => BusCandidates {
                bus: Bus::System,
                addresses: BusAddress::parse_list(SYSTEM_BUS_DEFAULT),
                source: "the default system bus address".to_owned(),
            },
        }
    }

    /// `DBUS_SESSION_BUS_ADDRESS`, then `$XDG_RUNTIME_DIR/bus`, where systemd puts the user
    /// bus when the variable is missing or names no Unix socket.
    fn session(variable: Option<OsString>, runtime_directory: Option<OsString>) -> BusCandidates {
        let text = variable.map(|value| value.to_string_lossy().into_owned());
        let mut addresses = text.as_deref().map(BusAddress::parse_list).unwrap_or_default();
        let mut sources = Vec::new();
        if let Some(text) = &text {
            sources.push(format!("DBUS_SESSION_BUS_ADDRESS={text}"));
        }
        if addresses.is_empty()
            && let Some(directory) = runtime_directory
        {
            let mut socket = PathBuf::from(directory);
            socket.push("bus");
            sources.push(format!("XDG_RUNTIME_DIR ({})", socket.display()));
            addresses.push(BusAddress::Path(socket));
        }
        if sources.is_empty() {
            sources.push("DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR, both unset".to_owned());
        }
        BusCandidates { bus: Bus::Session, addresses, source: sources.join(" and ") }
    }
}

pub(crate) struct Monitor {
    /// Handles to the reader sockets, to shut them down from `Drop`.
    sockets: Vec<UnixStream>,
    readers: Vec<JoinHandle<()>>,
}

impl Monitor {
    pub(crate) fn start(delivery: Arc<Delivery>) -> io::Result<Monitor> {
        let candidates = [
            BusCandidates::system(env::var_os("DBUS_SYSTEM_BUS_ADDRESS")),
            BusCandidates::session(
                env::var_os("DBUS_SESSION_BUS_ADDRESS"),
                env::var_os("XDG_RUNTIME_DIR"),
            ),
        ];
        Monitor::start_on(&candidates, effective_user_id(), &delivery)
    }

    /// Connects to every bus it can and starts a reader for each. Fails only if none works.
    pub(crate) fn start_on(
        candidates: &[BusCandidates],
        user_id: u32,
        delivery: &Arc<Delivery>,
    ) -> io::Result<Monitor> {
        let mut monitor = Monitor { sockets: Vec::new(), readers: Vec::new() };
        let mut failures = Vec::new();
        for candidate in candidates {
            let started = connect(candidate, user_id).and_then(|(connection, watch)| {
                monitor
                    .spawn_reader(candidate.bus, connection, watch, Arc::clone(delivery))
                    .map_err(|error| format!("{} bus reader thread: {error}", candidate.bus))
            });
            if let Err(failure) = started {
                failures.push(failure);
            }
        }
        if monitor.readers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!(
                    "(D-Bus): expected a reachable system or session bus | received: {}",
                    failures.join("; ")
                ),
            ));
        }
        Ok(monitor)
    }

    fn spawn_reader(
        &mut self,
        bus: Bus,
        mut connection: Connection,
        mut watch: Watch,
        delivery: Arc<Delivery>,
    ) -> io::Result<()> {
        let socket = connection.socket()?;
        let reader =
            thread::Builder::new().name(format!("chaveiro-session-{bus}")).spawn(move || {
                // Ends when `Drop` shuts the socket down or the bus hangs up.
                while let Ok(message) = connection.next_message() {
                    if let Some(event) = watch.event_for(&message) {
                        delivery.deliver(event);
                    }
                }
            })?;
        self.sockets.push(socket);
        self.readers.push(reader);
        Ok(())
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        for socket in &self.sockets {
            let _ = socket.shutdown(Shutdown::Both);
        }
        // A callback that drops the monitor runs on a reader thread. That thread cannot join
        // itself, and the other reader may be waiting for the delivery lock the callback
        // holds, so nothing is joined; the shut-down readers exit on their own.
        let current = thread::current().id();
        if self.readers.iter().any(|reader| reader.thread().id() == current) {
            return;
        }
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}

fn effective_user_id() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Tries each address in turn; the first that accepts the subscriptions wins.
fn connect(candidates: &BusCandidates, user_id: u32) -> Result<(Connection, Watch), String> {
    if candidates.addresses.is_empty() {
        return Err(format!(
            "{} bus: no unix:path or unix:abstract address in {}",
            candidates.bus, candidates.source
        ));
    }
    let mut errors = Vec::new();
    for address in &candidates.addresses {
        let attempt =
            Connection::open(address, user_id, SETUP_TIMEOUT).and_then(|mut connection| {
                let watch = subscribe(&mut connection, candidates.bus)?;
                connection.wait_without_timeout()?;
                Ok((connection, watch))
            });
        match attempt {
            Ok(ready) => return Ok(ready),
            Err(error) => errors.push(format!("{address} ({error})")),
        }
    }
    Err(format!("{} bus from {}: {}", candidates.bus, candidates.source, errors.join(", ")))
}

fn subscribe(connection: &mut Connection, bus: Bus) -> io::Result<Watch> {
    match bus {
        Bus::System => {
            add_match(
                connection,
                &format!(
                    "type='signal',sender='{BUS_NAME}',path='{BUS_PATH}',\
                     interface='{BUS_INTERFACE}',member='NameOwnerChanged',arg0='{LOGIN1}'"
                ),
            )?;
            // Without logind nothing is reported until it starts and NameOwnerChanged
            // names its owner.
            let login1_owner = connection
                .call(Call {
                    destination: BUS_NAME,
                    path: BUS_PATH,
                    interface: BUS_INTERFACE,
                    member: "GetNameOwner",
                    signature: "s",
                    body: &dbus::string_body(LOGIN1),
                })
                .and_then(|reply| reply.body().string().map(str::to_owned))
                .ok();
            // A process outside every logind session (a system service, a container, a
            // shell started by `wsl.exe`) has no session to watch; the manager signals still
            // apply.
            let session_path = connection
                .call(Call {
                    destination: LOGIN1,
                    path: LOGIN1_PATH,
                    interface: MANAGER,
                    member: "GetSession",
                    signature: "s",
                    body: &dbus::string_body("auto"),
                })
                .and_then(|reply| reply.body().object_path().map(str::to_owned))
                .ok();
            for member in ["PrepareForSleep", "PrepareForShutdown", "SessionRemoved"] {
                add_match(
                    connection,
                    &format!(
                        "type='signal',sender='{LOGIN1}',path='{LOGIN1_PATH}',\
                         interface='{MANAGER}',member='{member}'"
                    ),
                )?;
            }
            if let Some(path) = &session_path {
                add_match(
                    connection,
                    &format!("type='signal',sender='{LOGIN1}',path='{path}',interface='{SESSION}'"),
                )?;
                add_match(
                    connection,
                    &format!(
                        "type='signal',sender='{LOGIN1}',path='{path}',interface='{PROPERTIES}',\
                         member='PropertiesChanged',arg0='{SESSION}'"
                    ),
                )?;
            }
            Ok(Watch::System(SystemWatch { login1_owner, session_path }))
        }
        Bus::Session => {
            for interface in SCREEN_SAVERS {
                add_match(
                    connection,
                    &format!("type='signal',interface='{interface}',member='ActiveChanged'"),
                )?;
            }
            Ok(Watch::Session)
        }
    }
}

fn add_match(connection: &mut Connection, rule: &str) -> io::Result<()> {
    connection
        .call(Call {
            destination: BUS_NAME,
            path: BUS_PATH,
            interface: BUS_INTERFACE,
            member: "AddMatch",
            signature: "s",
            body: &dbus::string_body(rule),
        })
        .map(drop)
}

/// Turns the signals of one bus into events.
pub(crate) enum Watch {
    System(SystemWatch),
    Session,
}

impl Watch {
    pub(crate) fn event_for(&mut self, message: &Message) -> Option<SessionEvent> {
        if message.message_type != MessageType::Signal {
            return None;
        }
        match self {
            Watch::System(watch) => watch.event_for(message),
            Watch::Session => screen_saver_event(message),
        }
    }
}

pub(crate) struct SystemWatch {
    /// The unique name that owns `org.freedesktop.login1`. Signals from anyone else are
    /// ignored: any client may send a signal straight to this connection.
    login1_owner: Option<String>,
    /// The caller's session object, when it has one.
    session_path: Option<String>,
}

impl SystemWatch {
    fn event_for(&mut self, message: &Message) -> Option<SessionEvent> {
        let interface = message.interface.as_deref()?;
        let member = message.member.as_deref()?;
        let sender = message.sender.as_deref()?;
        if sender == BUS_NAME {
            if interface == BUS_INTERFACE && member == "NameOwnerChanged" {
                self.track_login1_owner(message);
            }
            return None;
        }
        if self.login1_owner.as_deref() != Some(sender) {
            return None;
        }
        let own_session = message.path.is_some() && message.path == self.session_path;
        let lock_state = |locked: bool| {
            if locked { SessionEvent::Locked } else { SessionEvent::Unlocked }
        };
        match (interface, member, message.signature.as_str()) {
            (MANAGER, "PrepareForSleep", "b") => Some(if first_boolean(message)? {
                SessionEvent::Suspending
            } else {
                SessionEvent::Resumed
            }),
            // `false` means a shutdown was cancelled.
            (MANAGER, "PrepareForShutdown", "b") => {
                first_boolean(message)?.then_some(SessionEvent::Ending)
            }
            (MANAGER, "SessionRemoved", "so") => {
                let mut body = message.body();
                body.string().ok()?;
                let path = body.object_path().ok()?;
                (Some(path) == self.session_path.as_deref()).then_some(SessionEvent::Ending)
            }
            (SESSION, "Lock", "") if own_session => Some(SessionEvent::Locked),
            (SESSION, "Unlock", "") if own_session => Some(SessionEvent::Unlocked),
            (PROPERTIES, "PropertiesChanged", "sa{sv}as") if own_session => {
                locked_hint(message).ok().flatten().map(lock_state)
            }
            _ => None,
        }
    }

    fn track_login1_owner(&mut self, message: &Message) {
        if message.signature != "sss" {
            return;
        }
        let mut body = message.body();
        let (Ok(name), Ok(_old_owner), Ok(new_owner)) =
            (body.string(), body.string(), body.string())
        else {
            return;
        };
        if name == LOGIN1 {
            self.login1_owner = Some(new_owner.to_owned()).filter(|owner| !owner.is_empty());
        }
    }
}

fn screen_saver_event(message: &Message) -> Option<SessionEvent> {
    let interface = message.interface.as_deref()?;
    if !SCREEN_SAVERS.contains(&interface)
        || message.member.as_deref() != Some("ActiveChanged")
        || message.signature != "b"
    {
        return None;
    }
    Some(if first_boolean(message)? { SessionEvent::Locked } else { SessionEvent::Unlocked })
}

fn first_boolean(message: &Message) -> Option<bool> {
    message.body().boolean().ok()
}

/// The new `LockedHint` from a session's `PropertiesChanged(sa{sv}as)`, if it is among the
/// changed properties.
fn locked_hint(message: &Message) -> io::Result<Option<bool>> {
    let mut body = message.body();
    if body.string()? != SESSION {
        return Ok(None);
    }
    let end = body.array_end(8)?;
    let mut hint = None;
    while body.position() < end {
        body.align(8)?;
        let name = body.string()?;
        let signature = body.signature()?;
        if name == "LockedHint" && signature == "b" {
            hint = Some(body.boolean()?);
        } else {
            body.skip(signature)?;
        }
    }
    if body.position() != end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "(PropertiesChanged): expected properties ending at offset {end} | received: {}",
                body.position()
            ),
        ));
    }
    Ok(hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::{Endian, Outgoing, Writer, decode_message, encode};
    use crate::fake_bus::{
        self, FakeBus, FakeBusScript, LOGIN1_OWNER, SESSION_PATH, boolean, name_owner_changed,
        properties_changed, session_removed,
    };
    use crate::test_support::{drop_promptly, expect_events, expect_no_more_events, record_events};
    use SessionEvent::{Ending, Locked, Resumed, Suspending, Unlocked};

    const OTHER_SESSION_PATH: &str = "/org/freedesktop/login1/session/_33";

    fn incoming(
        endian: Endian,
        sender: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Message {
        decode_message(&encode(
            endian,
            &Outgoing {
                message_type: MessageType::Signal,
                serial: 9,
                path,
                interface,
                member,
                sender,
                signature,
                body,
                ..Outgoing::EMPTY
            },
        ))
        .unwrap()
    }

    fn from_logind(
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Message {
        incoming(Endian::Little, LOGIN1_OWNER, path, interface, member, signature, body)
    }

    fn system_watch() -> Watch {
        Watch::System(SystemWatch {
            login1_owner: Some(LOGIN1_OWNER.to_owned()),
            session_path: Some(SESSION_PATH.to_owned()),
        })
    }

    fn system_event(message: &Message) -> Option<SessionEvent> {
        system_watch().event_for(message)
    }

    #[test]
    fn prepare_for_sleep_reports_suspend_and_resume() {
        let sleep =
            |start| from_logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &boolean(start));
        assert_eq!(system_event(&sleep(true)), Some(Suspending));
        assert_eq!(system_event(&sleep(false)), Some(Resumed));
    }

    #[test]
    fn prepare_for_shutdown_reports_ending_only_when_starting() {
        let shutdown =
            |start| from_logind(LOGIN1_PATH, MANAGER, "PrepareForShutdown", "b", &boolean(start));
        assert_eq!(system_event(&shutdown(true)), Some(Ending));
        assert_eq!(system_event(&shutdown(false)), None);
    }

    #[test]
    fn session_removed_reports_ending_for_the_callers_session_only() {
        let removed = |path| {
            from_logind(LOGIN1_PATH, MANAGER, "SessionRemoved", "so", &session_removed("32", path))
        };
        assert_eq!(system_event(&removed(SESSION_PATH)), Some(Ending));
        assert_eq!(system_event(&removed(OTHER_SESSION_PATH)), None);
    }

    #[test]
    fn session_lock_and_unlock_count_for_the_callers_session_only() {
        assert_eq!(
            system_event(&from_logind(SESSION_PATH, SESSION, "Lock", "", &[])),
            Some(Locked)
        );
        assert_eq!(
            system_event(&from_logind(SESSION_PATH, SESSION, "Unlock", "", &[])),
            Some(Unlocked)
        );
        assert_eq!(system_event(&from_logind(OTHER_SESSION_PATH, SESSION, "Lock", "", &[])), None);
    }

    #[test]
    fn locked_hint_changes_report_lock_state() {
        let changed = |hint| {
            from_logind(
                SESSION_PATH,
                PROPERTIES,
                "PropertiesChanged",
                "sa{sv}as",
                &properties_changed(SESSION, hint),
            )
        };
        assert_eq!(system_event(&changed(Some(true))), Some(Locked));
        assert_eq!(system_event(&changed(Some(false))), Some(Unlocked));
        assert_eq!(system_event(&changed(None)), None, "(no LockedHint): expected no event");
        let other_interface = from_logind(
            SESSION_PATH,
            PROPERTIES,
            "PropertiesChanged",
            "sa{sv}as",
            &properties_changed("org.freedesktop.login1.User", Some(true)),
        );
        assert_eq!(system_event(&other_interface), None);
    }

    #[test]
    fn big_endian_signals_decode_the_same() {
        let big = |interface, member, signature, body: &[u8], path| {
            incoming(Endian::Big, LOGIN1_OWNER, path, interface, member, signature, body)
        };
        let mut sleep_body = Writer::new(Endian::Big);
        sleep_body.boolean(true);
        let sleep_body = sleep_body.into_bytes();
        assert_eq!(
            system_event(&big(MANAGER, "PrepareForSleep", "b", &sleep_body, LOGIN1_PATH)),
            Some(Suspending)
        );
        let hint = fake_bus::properties_changed_in(Endian::Big, SESSION, Some(true));
        assert_eq!(
            system_event(&big(PROPERTIES, "PropertiesChanged", "sa{sv}as", &hint, SESSION_PATH)),
            Some(Locked)
        );
    }

    #[test]
    fn wrong_signatures_and_malformed_bodies_are_ignored() {
        let mut number = Writer::new(Endian::Little);
        number.u32(1);
        let number = number.into_bytes();
        for message in [
            from_logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "u", &number),
            from_logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &{
                let mut two = Writer::new(Endian::Little);
                two.u32(2);
                two.into_bytes()
            }),
            from_logind(
                LOGIN1_PATH,
                MANAGER,
                "SessionRemoved",
                "ss",
                &session_removed("32", SESSION_PATH),
            ),
            from_logind(SESSION_PATH, SESSION, "Lock", "b", &boolean(true)),
            // A dict whose length runs past its entries.
            from_logind(SESSION_PATH, PROPERTIES, "PropertiesChanged", "sa{sv}as", &{
                let mut body = properties_changed(SESSION, Some(true));
                // After the interface string: length, text, NUL, then alignment to 4.
                let length_at = (4 + SESSION.len() + 1).next_multiple_of(4);
                body.get_mut(length_at..length_at + 4)
                    .unwrap()
                    .copy_from_slice(&u32::MAX.to_le_bytes());
                body
            }),
        ] {
            assert_eq!(system_event(&message), None, "({message:?}): expected no event");
        }
    }

    #[test]
    fn unknown_signals_and_method_calls_are_ignored() {
        let unknown = from_logind(
            LOGIN1_PATH,
            MANAGER,
            "SessionNew",
            "so",
            &session_removed("3", SESSION_PATH),
        );
        assert_eq!(system_event(&unknown), None);
        let call = decode_message(&encode(
            Endian::Little,
            &Outgoing {
                path: LOGIN1_PATH,
                interface: MANAGER,
                member: "PrepareForSleep",
                sender: LOGIN1_OWNER,
                signature: "b",
                body: &boolean(true),
                ..Outgoing::EMPTY
            },
        ))
        .unwrap();
        assert_eq!(system_event(&call), None, "(method call): expected no event");
    }

    #[test]
    fn signals_from_anyone_but_logind_are_ignored() {
        let forged = incoming(
            Endian::Little,
            ":1.99",
            LOGIN1_PATH,
            MANAGER,
            "PrepareForSleep",
            "b",
            &boolean(true),
        );
        assert_eq!(system_event(&forged), None);
        let mut without_logind = Watch::System(SystemWatch {
            login1_owner: None,
            session_path: Some(SESSION_PATH.to_owned()),
        });
        let lock = from_logind(SESSION_PATH, SESSION, "Lock", "", &[]);
        assert_eq!(without_logind.event_for(&lock), None, "(no login1 owner): expected no event");
    }

    #[test]
    fn name_owner_changed_from_the_bus_moves_trust_to_the_new_logind() {
        let mut watch = system_watch();
        let lock_from =
            |sender| incoming(Endian::Little, sender, SESSION_PATH, SESSION, "Lock", "", &[]);
        let owner_changed = |sender, new_owner| {
            incoming(
                Endian::Little,
                sender,
                BUS_PATH,
                BUS_INTERFACE,
                "NameOwnerChanged",
                "sss",
                &name_owner_changed(LOGIN1, LOGIN1_OWNER, new_owner),
            )
        };
        // Only the bus itself may announce a new owner.
        assert_eq!(watch.event_for(&owner_changed(":1.99", ":1.99")), None);
        assert_eq!(watch.event_for(&lock_from(":1.99")), None);

        assert_eq!(watch.event_for(&owner_changed(BUS_NAME, ":1.7")), None);
        assert_eq!(watch.event_for(&lock_from(LOGIN1_OWNER)), None);
        assert_eq!(watch.event_for(&lock_from(":1.7")), Some(Locked));

        assert_eq!(watch.event_for(&owner_changed(BUS_NAME, "")), None);
        assert_eq!(watch.event_for(&lock_from(":1.7")), None, "(logind gone): expected no event");
    }

    #[test]
    fn screen_saver_active_changed_reports_lock_state() {
        let mut watch = Watch::Session;
        for interface in SCREEN_SAVERS {
            let active = |value| {
                incoming(
                    Endian::Little,
                    ":1.50",
                    "/org/gnome/ScreenSaver",
                    interface,
                    "ActiveChanged",
                    "b",
                    &boolean(value),
                )
            };
            assert_eq!(watch.event_for(&active(true)), Some(Locked), "({interface})");
            assert_eq!(watch.event_for(&active(false)), Some(Unlocked), "({interface})");
        }
        let other_member = incoming(
            Endian::Little,
            ":1.50",
            "/ScreenSaver",
            "org.freedesktop.ScreenSaver",
            "WakeUpScreen",
            "",
            &[],
        );
        assert_eq!(watch.event_for(&other_member), None);
        let wrong_signature = incoming(
            Endian::Little,
            ":1.50",
            "/ScreenSaver",
            "org.freedesktop.ScreenSaver",
            "ActiveChanged",
            "s",
            &fake_bus::string("yes"),
        );
        assert_eq!(watch.event_for(&wrong_signature), None);
    }

    #[test]
    fn system_bus_address_comes_from_the_environment_or_the_default() {
        let default = BusCandidates::system(None);
        assert_eq!(
            default.addresses,
            [BusAddress::Path(PathBuf::from("/run/dbus/system_bus_socket"))]
        );
        let custom = BusCandidates::system(Some("unix:abstract=sys".into()));
        assert_eq!(custom.addresses, [BusAddress::Abstract(b"sys".to_vec())]);
        assert_eq!(custom.source, "DBUS_SYSTEM_BUS_ADDRESS=unix:abstract=sys");
    }

    #[test]
    fn session_bus_address_falls_back_to_the_runtime_directory() {
        let from_variable =
            BusCandidates::session(Some("unix:path=/run/user/1000/bus".into()), Some("/x".into()));
        assert_eq!(
            from_variable.addresses,
            [BusAddress::Path(PathBuf::from("/run/user/1000/bus"))]
        );

        let unusable_variable =
            BusCandidates::session(Some("tcp:host=x".into()), Some("/run/user/7".into()));
        assert_eq!(
            unusable_variable.addresses,
            [BusAddress::Path(PathBuf::from("/run/user/7/bus"))]
        );
        assert!(
            unusable_variable.source.contains("tcp:host=x"),
            "received: {}",
            unusable_variable.source
        );

        let nothing = BusCandidates::session(None, None);
        assert_eq!(nothing.addresses, []);
        assert_eq!(nothing.source, "DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR, both unset");
    }

    fn missing(bus: Bus) -> BusCandidates {
        BusCandidates {
            bus,
            addresses: vec![BusAddress::Path(PathBuf::from(format!(
                "/nonexistent/chaveiro-{bus}"
            )))],
            source: "the test".to_owned(),
        }
    }

    #[test]
    fn system_bus_signals_arrive_in_order_without_repeats() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        let logind = |path, interface, member, signature, body: &[u8]| {
            bus.signal(LOGIN1_OWNER, path, interface, member, signature, body)
        };
        bus.emit(&logind(SESSION_PATH, SESSION, "Lock", "", &[]));
        // GNOME also sets LockedHint for the same lock: one event, not two.
        bus.emit(&logind(
            SESSION_PATH,
            PROPERTIES,
            "PropertiesChanged",
            "sa{sv}as",
            &properties_changed(SESSION, Some(true)),
        ));
        bus.emit(&logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &boolean(true)));
        bus.emit(&logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &boolean(false)));
        bus.emit(&logind(SESSION_PATH, SESSION, "Unlock", "", &[]));
        bus.emit(&logind(
            LOGIN1_PATH,
            MANAGER,
            "SessionRemoved",
            "so",
            &session_removed("32", SESSION_PATH),
        ));
        expect_events(&events, &[Locked, Suspending, Resumed, Unlocked, Ending]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn setup_authenticates_and_subscribes_to_the_callers_session() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, _events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        let calls = bus.calls();
        assert_eq!(calls.first().map(String::as_str), Some("AUTH EXTERNAL 31303030"));
        assert_eq!(calls.get(1).map(String::as_str), Some("org.freedesktop.DBus.Hello()"));
        for expected in [
            "org.freedesktop.DBus.GetNameOwner(org.freedesktop.login1)",
            "org.freedesktop.login1.Manager.GetSession(auto)",
        ] {
            assert!(
                calls.iter().any(|call| call == expected),
                "expected {expected} | received: {calls:#?}"
            );
        }
        let session_rules = calls
            .iter()
            .filter(|call| {
                call.contains("AddMatch") && call.contains(&format!("path='{SESSION_PATH}'"))
            })
            .count();
        assert_eq!(
            session_rules, 2,
            "(AddMatch): expected Session and PropertiesChanged rules | received: {calls:#?}"
        );
        drop_promptly(monitor);
    }

    #[test]
    fn outside_a_session_only_manager_signals_count() {
        let bus = FakeBus::start(FakeBusScript { session_path: None, ..FakeBusScript::LOGIND });
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        let calls = bus.calls();
        assert!(
            !calls.iter().any(|call| call.contains("login1/session/")),
            "(AddMatch): expected no session rules | received: {calls:#?}"
        );
        bus.emit(&bus.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        bus.emit(&bus.signal(
            LOGIN1_OWNER,
            LOGIN1_PATH,
            MANAGER,
            "PrepareForShutdown",
            "b",
            &boolean(true),
        ));
        expect_events(&events, &[Ending]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn forged_signals_on_the_wire_are_ignored() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        bus.emit(&bus.signal(
            ":1.99",
            LOGIN1_PATH,
            MANAGER,
            "PrepareForSleep",
            "b",
            &boolean(true),
        ));
        // Garbage that still frames correctly is skipped, not fatal.
        let mut garbled =
            bus.signal(LOGIN1_OWNER, LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &boolean(true));
        garbled[3] = 9;
        bus.emit(&garbled);
        bus.emit(&bus.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        expect_events(&events, &[Locked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn session_bus_alone_is_enough() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(
            &[missing(Bus::System), bus.candidates(Bus::Session)],
            1000,
            &delivery,
        )
        .unwrap();
        let active = |interface, value| {
            bus.signal(
                ":1.50",
                "/org/gnome/ScreenSaver",
                interface,
                "ActiveChanged",
                "b",
                &boolean(value),
            )
        };
        bus.emit(&active("org.gnome.ScreenSaver", true));
        bus.emit(&active("org.freedesktop.ScreenSaver", true));
        bus.emit(&active("org.freedesktop.ScreenSaver", false));
        expect_events(&events, &[Locked, Unlocked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn both_buses_feed_one_filter() {
        let system = FakeBus::start(FakeBusScript::LOGIND);
        let session = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(
            &[system.candidates(Bus::System), session.candidates(Bus::Session)],
            1000,
            &delivery,
        )
        .unwrap();
        let active = |value| {
            session.signal(
                ":1.50",
                "/org/gnome/ScreenSaver",
                "org.gnome.ScreenSaver",
                "ActiveChanged",
                "b",
                &boolean(value),
            )
        };
        system.emit(&system.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        expect_events(&events, &[Locked]);
        session.emit(&active(true));
        session.emit(&active(false));
        expect_events(&events, &[Unlocked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn no_reachable_bus_is_an_error_naming_every_address() {
        let (delivery, _events) = record_events();
        let error =
            Monitor::start_on(&[missing(Bus::System), missing(Bus::Session)], 1000, &delivery)
                .map(drop)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected, "received: {error}");
        let text = error.to_string();
        assert!(
            text.starts_with("(D-Bus): expected a reachable system or session bus"),
            "received: {text}"
        );
        for address in
            ["unix:path=/nonexistent/chaveiro-system", "unix:path=/nonexistent/chaveiro-session"]
        {
            assert!(text.contains(address), "expected {address} | received: {text}");
        }

        let unset = BusCandidates::session(None, None);
        let error = Monitor::start_on(&[unset], 1000, &delivery).map(drop).unwrap_err();
        assert!(error.to_string().contains("both unset"), "received: {error}");
    }

    #[test]
    fn rejected_authentication_is_reported() {
        let bus = FakeBus::start(FakeBusScript { accept_auth: false, ..FakeBusScript::LOGIND });
        let (delivery, _events) = record_events();
        let error = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery)
            .map(drop)
            .unwrap_err();
        assert!(
            error.to_string().contains("(D-Bus auth): expected OK <guid>"),
            "received: {error}"
        );
    }

    #[test]
    fn bus_hanging_up_ends_the_reader_and_drop_still_returns() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        bus.disconnect();
        drop_promptly(monitor);
        expect_no_more_events(&events);
    }

    #[test]
    fn callback_may_drop_its_own_monitor() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let slot = Arc::new(std::sync::Mutex::new(None::<Monitor>));
        let (dropped, dropped_in_callback) = std::sync::mpsc::channel();
        let callback_slot = Arc::clone(&slot);
        let delivery = Delivery::new(move |_| {
            drop(callback_slot.lock().unwrap().take());
            let _ = dropped.send(());
        });
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        *slot.lock().unwrap() = Some(monitor);
        bus.emit(&bus.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        assert!(
            dropped_in_callback.recv_timeout(crate::test_support::PATIENCE).is_ok(),
            "(Drop in callback): expected the callback to finish | received: timeout"
        );
    }

    /// Needs a real system bus with logind, as on a systemd distribution or WSL with
    /// systemd enabled. Locks nothing; it only subscribes and unsubscribes.
    #[test]
    #[ignore = "needs a running system bus with logind"]
    fn real_system_bus_accepts_the_subscriptions() {
        let (delivery, _events) = record_events();
        let system = BusCandidates::system(env::var_os("DBUS_SYSTEM_BUS_ADDRESS"));
        let address = system.addresses.first().unwrap();
        let mut connection = Connection::open(address, effective_user_id(), SETUP_TIMEOUT).unwrap();
        let Watch::System(watch) = subscribe(&mut connection, Bus::System).unwrap() else {
            panic!("(subscribe): expected a system bus watch | received: a session bus watch");
        };
        assert!(
            watch.login1_owner.as_deref().is_some_and(|owner| owner.starts_with(':')),
            "(GetNameOwner): expected logind's unique name | received: {:?}",
            watch.login1_owner
        );
        // Outside a logind session (a `wsl.exe` shell) the path is None; inside one it is set.
        eprintln!(
            "(real logind): owner {:?}, session {:?}",
            watch.login1_owner, watch.session_path
        );
        drop(connection);

        let monitor = Monitor::start_on(&[system], effective_user_id(), &delivery).unwrap();
        drop_promptly(monitor);
        let public = crate::SessionMonitor::start(|_| {}).unwrap();
        drop_promptly(public);
    }
}
