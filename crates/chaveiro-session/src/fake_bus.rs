// SPDX-License-Identifier: MIT OR Apache-2.0

//! An in-process stand-in for a D-Bus daemon, for end-to-end tests of the Linux backend.
//!
//! [`FakeBus`] listens on a Unix socket in the temp directory, accepts one client, performs
//! the SASL handshake, and answers `Hello`, `AddMatch`, `GetNameOwner` and `GetSession` the
//! way the system bus with logind does. Tests then [`FakeBus::emit`] signals built with
//! [`FakeBus::signal`].

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::dbus::{self, BusAddress, Endian, MessageType, Outgoing, Writer};
use crate::linux::{Bus, BusCandidates};

/// The unique name the fake gives logind.
pub(crate) const LOGIN1_OWNER: &str = ":1.2";
/// The object path of the caller's session.
pub(crate) const SESSION_PATH: &str = "/org/freedesktop/login1/session/_32";
/// The unique name the fake gives its client.
pub(crate) const CLIENT_NAME: &str = ":1.42";

/// How the fake bus answers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FakeBusScript {
    pub(crate) accept_auth: bool,
    /// `None` makes `GetNameOwner(org.freedesktop.login1)` fail, as without logind.
    pub(crate) login1_owner: Option<&'static str>,
    /// `None` makes `GetSession("auto")` fail, as for a process outside any session.
    pub(crate) session_path: Option<&'static str>,
}

impl FakeBusScript {
    /// A system bus with logind and a caller inside a session.
    pub(crate) const LOGIND: FakeBusScript = FakeBusScript {
        accept_auth: true,
        login1_owner: Some(LOGIN1_OWNER),
        session_path: Some(SESSION_PATH),
    };
}

/// The fake daemon. Dropping it removes the socket file.
pub(crate) struct FakeBus {
    path: PathBuf,
    /// The write side of the accepted connection, shared by replies and emitted signals so
    /// that messages never interleave.
    client: Arc<Mutex<Option<UnixStream>>>,
    /// What the client sent: the AUTH line, then `Interface.Member(first string argument)`.
    calls: Arc<Mutex<Vec<String>>>,
    next_serial: AtomicU32,
}

impl FakeBus {
    pub(crate) fn start(script: FakeBusScript) -> FakeBus {
        static NEXT_SOCKET: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "chaveiro-session-bus-{}-{}",
            std::process::id(),
            NEXT_SOCKET.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let bus = FakeBus {
            path,
            client: Arc::new(Mutex::new(None)),
            calls: Arc::new(Mutex::new(Vec::new())),
            next_serial: AtomicU32::new(1000),
        };
        let client = Arc::clone(&bus.client);
        let calls = Arc::clone(&bus.calls);
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                // The client hanging up ends the conversation; nothing to report.
                let _ = serve(stream, script, &client, &calls);
            }
        });
        bus
    }

    pub(crate) fn candidates(&self, bus: Bus) -> BusCandidates {
        BusCandidates {
            bus,
            addresses: vec![BusAddress::Path(self.path.clone())],
            source: "the fake bus".to_owned(),
        }
    }

    pub(crate) fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// A signal message from `sender`, in little-endian order.
    pub(crate) fn signal(
        &self,
        sender: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Vec<u8> {
        dbus::encode(
            Endian::Little,
            &Outgoing {
                message_type: MessageType::Signal,
                serial: self.next_serial.fetch_add(1, Ordering::Relaxed),
                path,
                interface,
                member,
                sender,
                signature,
                body,
                ..Outgoing::EMPTY
            },
        )
    }

    /// Sends raw bytes to the connected client.
    pub(crate) fn emit(&self, bytes: &[u8]) {
        let mut client = self.client.lock().unwrap();
        let stream = client.as_mut().expect("(FakeBus): expected a connected client");
        stream.write_all(bytes).unwrap();
    }

    /// Hangs up on the client, as a bus that restarts does.
    pub(crate) fn disconnect(&self) {
        if let Some(stream) = self.client.lock().unwrap().take() {
            stream.shutdown(Shutdown::Both).unwrap();
        }
    }
}

impl Drop for FakeBus {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn serve(
    mut stream: UnixStream,
    script: FakeBusScript,
    client: &Mutex<Option<UnixStream>>,
    calls: &Mutex<Vec<String>>,
) -> io::Result<()> {
    let mut nul = [0u8; 1];
    stream.read_exact(&mut nul)?;
    assert_eq!(nul, [0], "(FakeBus): expected the credentials byte first");
    let auth = read_line(&mut stream)?;
    calls.lock().unwrap().push(auth);
    if !script.accept_auth {
        return stream.write_all(b"REJECTED EXTERNAL\r\n");
    }
    stream.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")?;
    let begin = read_line(&mut stream)?;
    assert_eq!(begin, "BEGIN", "(FakeBus): expected BEGIN after OK");
    *client.lock().unwrap() = Some(stream.try_clone()?);

    let mut serial = 1u32;
    loop {
        let mut fixed = [0u8; 16];
        stream.read_exact(&mut fixed)?;
        let length = usize::try_from(dbus::framed_length(&fixed)?).unwrap();
        let mut bytes = fixed.to_vec();
        bytes.resize(length, 0);
        stream.read_exact(&mut bytes[16..])?;
        let call = dbus::decode_message(&bytes)?;
        let interface = call.interface.clone().unwrap_or_default();
        let member = call.member.clone().unwrap_or_default();
        let argument = if call.signature.starts_with('s') {
            call.body().string()?.to_owned()
        } else {
            String::new()
        };
        calls.lock().unwrap().push(format!("{interface}.{member}({argument})"));

        let (signature, body, error) = match member.as_str() {
            "Hello" => ("s", string(CLIENT_NAME), None),
            "AddMatch" => ("", Vec::new(), None),
            "GetNameOwner" => match script.login1_owner {
                Some(owner) if argument == "org.freedesktop.login1" => ("s", string(owner), None),
                _ => ("s", string("no owner"), Some("org.freedesktop.DBus.Error.NameHasNoOwner")),
            },
            "GetSession" => match script.session_path {
                Some(path) => ("o", string(path), None),
                None => (
                    "s",
                    string("Caller does not belong to any known session"),
                    Some("org.freedesktop.login1.NoSuchSession"),
                ),
            },
            _ => ("s", string("unknown"), Some("org.freedesktop.DBus.Error.UnknownMethod")),
        };
        serial += 1;
        let reply = dbus::encode(
            Endian::Little,
            &Outgoing {
                message_type: if error.is_some() {
                    MessageType::Error
                } else {
                    MessageType::MethodReturn
                },
                serial,
                error_name: error.unwrap_or_default(),
                reply_serial: Some(call.serial),
                destination: CLIENT_NAME,
                sender: "org.freedesktop.DBus",
                signature,
                body: &body,
                ..Outgoing::EMPTY
            },
        );
        let mut client = client.lock().unwrap();
        match client.as_mut() {
            Some(writer) => writer.write_all(&reply)?,
            None => return Ok(()),
        }
    }
}

fn read_line(stream: &mut UnixStream) -> io::Result<String> {
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        line.push(byte[0]);
    }
    line.truncate(line.len() - 2);
    Ok(String::from_utf8(line).unwrap())
}

/// A body holding one string, which also encodes an object path.
pub(crate) fn string(value: &str) -> Vec<u8> {
    dbus::string_body(value)
}

pub(crate) fn boolean(value: bool) -> Vec<u8> {
    let mut writer = Writer::new(Endian::Little);
    writer.boolean(value);
    writer.into_bytes()
}

/// The `so` body of `SessionRemoved`.
pub(crate) fn session_removed(id: &str, path: &str) -> Vec<u8> {
    let mut writer = Writer::new(Endian::Little);
    writer.string(id);
    writer.string(path);
    writer.into_bytes()
}

/// The `sss` body of `NameOwnerChanged`.
pub(crate) fn name_owner_changed(name: &str, old_owner: &str, new_owner: &str) -> Vec<u8> {
    let mut writer = Writer::new(Endian::Little);
    for value in [name, old_owner, new_owner] {
        writer.string(value);
    }
    writer.into_bytes()
}

/// The `sa{sv}as` body of `PropertiesChanged`, with `LockedHint` among other properties
/// when given, and one invalidated property.
pub(crate) fn properties_changed(interface: &str, locked_hint: Option<bool>) -> Vec<u8> {
    properties_changed_in(Endian::Little, interface, locked_hint)
}

pub(crate) fn properties_changed_in(
    endian: Endian,
    interface: &str,
    locked_hint: Option<bool>,
) -> Vec<u8> {
    let mut writer = Writer::new(endian);
    writer.string(interface);
    let changed = writer.begin_array(8);
    writer.pad(8);
    writer.string("Name");
    writer.signature("s");
    writer.string("alice");
    writer.pad(8);
    writer.string("IdleSinceHint");
    writer.signature("t");
    writer.pad(8);
    writer.u32(0);
    writer.u32(0);
    if let Some(locked) = locked_hint {
        writer.pad(8);
        writer.string("LockedHint");
        writer.signature("b");
        writer.boolean(locked);
    }
    writer.pad(8);
    writer.string("Display");
    writer.signature("(so)");
    writer.pad(8);
    writer.string("2");
    writer.string("/org/freedesktop/login1/session/_32");
    writer.end_array(changed);
    let invalidated = writer.begin_array(4);
    writer.string("IdleHint");
    writer.end_array(invalidated);
    writer.into_bytes()
}
