// SPDX-License-Identifier: GPL-3.0-or-later

//! The Secret Service calls over D-Bus, through `zbus`'s blocking connection.
//!
//! The secrets cross the bus in the clear (the `plain` session algorithm): the session bus
//! is a socket only the user can open, the same trust the tray and the notifications put in
//! it, and the encrypted algorithm would need a Diffie-Hellman exchange and AES, so a
//! crypto stack of its own, for a socket that is already private.

use std::collections::HashMap;
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use zbus::blocking::Connection;
use zbus::blocking::connection::Builder;
use zbus::zvariant::{Dict, DynamicType, ObjectPath, OwnedObjectPath, OwnedValue, Type, Value};
use zeroize::Zeroize;

use super::{Attributes, Creation, Deletion, NewItem, SecretServiceCalls, Unlocking};

const SERVICE: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_INTERFACE: &str = "org.freedesktop.Secret.Collection";
const ITEM_INTERFACE: &str = "org.freedesktop.Secret.Item";
const PROMPT_INTERFACE: &str = "org.freedesktop.Secret.Prompt";
const PROPERTIES_INTERFACE: &str = "org.freedesktop.DBus.Properties";
const ITEM_LABEL: &str = "org.freedesktop.Secret.Item.Label";
const ITEM_ATTRIBUTES: &str = "org.freedesktop.Secret.Item.Attributes";
/// The object path the service returns where there is no object: no prompt is needed, the
/// alias points nowhere.
const NO_OBJECT: &str = "/";
/// The error a provider answers a call that names a session it has dropped.
const NO_SESSION_ERROR: &str = "org.freedesktop.Secret.Error.NoSession";
const ACCESS_DENIED_ERROR: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// How long a call may wait for the provider. A provider that never answers would hold the
/// request that reached the store, and nothing a call here asks needs a person.
const CALL_TIMEOUT: Duration = Duration::from_secs(15);

/// A connection and the session opened on it. The provider drops the session with the
/// connection.
struct Link {
    connection: Connection,
    session: OwnedObjectPath,
}

/// The Secret Service of the session bus (or of the bus at an address a test gives).
///
/// The connection is made at the first call and kept. After a failure that leaves it
/// doubtful (the bus went away, the provider lost the session) it is dropped and the next
/// call makes a new one, so a provider that restarts is found again.
pub(in crate::credentials) struct BusCalls {
    /// Where the bus is; `None` is the user's session bus.
    address: Option<String>,
    link: Mutex<Option<Link>>,
}

impl std::fmt::Debug for BusCalls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("BusCalls").field("address", &self.address).finish_non_exhaustive()
    }
}

impl BusCalls {
    /// Calls to the user's session bus.
    pub(in crate::credentials) fn session_bus() -> Self {
        Self { address: None, link: Mutex::new(None) }
    }

    /// Calls to the bus at `address`, a D-Bus address such as `unix:path=/run/user/1000/bus`.
    #[cfg(test)]
    pub(in crate::credentials) fn at_address(address: &str) -> Self {
        Self { address: Some(address.to_owned()), link: Mutex::new(None) }
    }

    fn connect(&self) -> zbus::Result<Link> {
        let builder = match &self.address {
            Some(address) => Builder::address(address.as_str())?,
            None => Builder::session()?,
        };
        let connection = builder.method_timeout(CALL_TIMEOUT).build()?;
        // `plain` carries no key: the input is an empty string, the output ignored.
        let (_, session): (OwnedValue, OwnedObjectPath) = call(
            &connection,
            SERVICE_PATH,
            SERVICE_INTERFACE,
            "OpenSession",
            &("plain", Value::from("")),
        )?;
        Ok(Link { connection, session })
    }

    /// Runs `operation` on the connection, making it first when there is none. An error
    /// that leaves the connection in doubt drops it.
    fn with_link<R>(
        &self,
        what: &str,
        operation: impl FnOnce(&Link) -> zbus::Result<R>,
    ) -> io::Result<R> {
        let mut slot = self.link.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(self.connect().map_err(|error| io_error(what, &error))?);
        }
        let Some(link) = slot.as_ref() else {
            return Err(io::Error::other(format!(
                "(secret service {what}): expected a connection"
            )));
        };
        operation(link).map_err(|error| {
            if leaves_the_connection_in_doubt(&error) {
                *slot = None;
            }
            io_error(what, &error)
        })
    }

    /// Tells the provider this client will not run `prompt`, so it can forget it. A
    /// provider that already did, or fails, changes nothing for the caller.
    fn dismiss(link: &Link, prompt: &OwnedObjectPath) {
        let _: zbus::Result<()> =
            call(&link.connection, prompt.as_str(), PROMPT_INTERFACE, "Dismiss", &());
    }
}

/// One method call to the service, decoded as `R`.
fn call<B, R>(
    connection: &Connection,
    path: &str,
    interface: &str,
    method: &str,
    body: &B,
) -> zbus::Result<R>
where
    B: Serialize + DynamicType,
    R: DeserializeOwned + Type,
{
    let reply = connection.call_method(Some(SERVICE), path, Some(interface), method, body)?;
    reply.body().deserialize()
}

/// A property of an object of the service.
fn property(
    connection: &Connection,
    path: &str,
    interface: &str,
    name: &str,
) -> zbus::Result<OwnedValue> {
    call(connection, path, PROPERTIES_INTERFACE, "Get", &(interface, name))
}

/// Whether a failed call may have left the connection or its session unusable, as opposed
/// to the provider answering with an error of its own.
fn leaves_the_connection_in_doubt(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::MethodError(name, _, _) => name.as_str() == NO_SESSION_ERROR,
        _ => true,
    }
}

/// The error for the call `what` that failed with `error`.
fn io_error(what: &str, error: &zbus::Error) -> io::Error {
    let kind = match error {
        zbus::Error::MethodError(name, _, _) if name.as_str() == ACCESS_DENIED_ERROR => {
            io::ErrorKind::PermissionDenied
        }
        zbus::Error::InputOutput(cause) => cause.kind(),
        _ => io::ErrorKind::Other,
    };
    io::Error::new(
        kind,
        format!("(secret service {what}): expected a reply from {SERVICE} | received: {error}"),
    )
}

/// An object path the caller got from the provider, or an error for the one it made up.
fn object_path(path: &str) -> zbus::Result<ObjectPath<'_>> {
    Ok(ObjectPath::try_from(path)?)
}

impl SecretServiceCalls for BusCalls {
    fn default_collection(&self) -> io::Result<Option<String>> {
        self.with_link("ReadAlias default", |link| {
            let path: OwnedObjectPath =
                call(&link.connection, SERVICE_PATH, SERVICE_INTERFACE, "ReadAlias", &"default")?;
            Ok((path.as_str() != NO_OBJECT).then(|| path.to_string()))
        })
    }

    fn collection_label(&self, collection: &str) -> io::Result<String> {
        self.with_link("get Label", |link| {
            let label = property(&link.connection, collection, COLLECTION_INTERFACE, "Label")?;
            Ok(String::try_from(label)?)
        })
    }

    fn is_locked(&self, collection: &str) -> io::Result<bool> {
        self.with_link("get Locked", |link| {
            let locked = property(&link.connection, collection, COLLECTION_INTERFACE, "Locked")?;
            Ok(bool::try_from(locked)?)
        })
    }

    fn unlock(&self, collection: &str) -> io::Result<Unlocking> {
        self.with_link("Unlock", |link| {
            let (unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = call(
                &link.connection,
                SERVICE_PATH,
                SERVICE_INTERFACE,
                "Unlock",
                &(vec![object_path(collection)?],),
            )?;
            if prompt.as_str() != NO_OBJECT {
                // Only `Prompt` would show it. Not called: this client shows nothing.
                Self::dismiss(link, &prompt);
                return Ok(Unlocking::NeedsPrompt);
            }
            if unlocked.iter().any(|path| path.as_str() == collection) {
                Ok(Unlocking::Unlocked)
            } else {
                // No prompt and still not unlocked: a provider that refuses outright.
                Ok(Unlocking::NeedsPrompt)
            }
        })
    }

    fn find_items(&self, collection: &str, attributes: &Attributes) -> io::Result<Vec<String>> {
        self.with_link("SearchItems", |link| {
            let found: Vec<OwnedObjectPath> = call(
                &link.connection,
                collection,
                COLLECTION_INTERFACE,
                "SearchItems",
                attributes,
            )?;
            Ok(found.iter().map(ToString::to_string).collect())
        })
    }

    fn read_secret(&self, item: &str) -> io::Result<Vec<u8>> {
        self.with_link("GetSecret", |link| {
            // (session, parameters, value, content type)
            let (_, _, value, _): (OwnedObjectPath, Vec<u8>, Vec<u8>, String) = call(
                &link.connection,
                item,
                ITEM_INTERFACE,
                "GetSecret",
                &ObjectPath::from(&link.session),
            )?;
            Ok(value)
        })
    }

    fn create_item(&self, collection: &str, item: &NewItem<'_>) -> io::Result<Creation> {
        // The copy of the secret this call makes is wiped once the call returns; the
        // provider's and zbus's own buffers are out of this code's reach.
        let mut value = item.secret.to_vec();
        let created = self.with_link("CreateItem", |link| {
            let mut properties: HashMap<&str, Value<'_>> = HashMap::new();
            properties.insert(ITEM_LABEL, Value::from(item.label));
            properties.insert(ITEM_ATTRIBUTES, Value::from(Dict::from(item.attributes.clone())));
            let secret = (
                ObjectPath::from(&link.session),
                Vec::<u8>::new(),
                value.as_slice(),
                item.content_type,
            );
            let (created, prompt): (OwnedObjectPath, OwnedObjectPath) = call(
                &link.connection,
                collection,
                COLLECTION_INTERFACE,
                "CreateItem",
                &(properties, secret, item.replace),
            )?;
            if prompt.as_str() != NO_OBJECT {
                Self::dismiss(link, &prompt);
                return Ok(Creation::NeedsPrompt);
            }
            Ok(Creation::Created(created.to_string()))
        });
        value.zeroize();
        created
    }

    fn delete_item(&self, item: &str) -> io::Result<Deletion> {
        self.with_link("Delete", |link| {
            let prompt: OwnedObjectPath =
                call(&link.connection, item, ITEM_INTERFACE, "Delete", &())?;
            if prompt.as_str() != NO_OBJECT {
                Self::dismiss(link, &prompt);
                return Ok(Deletion::NeedsPrompt);
            }
            Ok(Deletion::Deleted)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_error_keeps_the_connection_and_a_lost_session_drops_it() {
        let method_error = |name: &str| {
            let message = zbus::Message::method_call("/", "Ping").unwrap().build(&()).unwrap();
            zbus::Error::MethodError(
                zbus::names::OwnedErrorName::try_from(name).unwrap(),
                None,
                message,
            )
        };
        assert!(
            !leaves_the_connection_in_doubt(&method_error("org.freedesktop.Secret.Error.IsLocked")),
            "(IsLocked): expected the connection kept"
        );
        assert!(
            leaves_the_connection_in_doubt(&method_error(NO_SESSION_ERROR)),
            "(NoSession): expected the connection dropped"
        );
        assert!(
            leaves_the_connection_in_doubt(&zbus::Error::Failure("gone".to_owned())),
            "(a failure that is no provider answer): expected the connection dropped"
        );
    }

    #[test]
    fn errors_name_the_call_and_the_cause() {
        let error = io_error("Unlock", &zbus::Error::Failure("boom".to_owned()));
        let text = error.to_string();
        assert!(
            text.starts_with(
                "(secret service Unlock): expected a reply from org.freedesktop.secrets"
            ) && text.contains("received:")
                && text.contains("boom"),
            "(error): expected the call and the cause | received: {text}"
        );
    }

    #[test]
    fn a_bus_that_is_not_there_is_an_error_naming_the_call() {
        let calls = BusCalls::at_address("unix:path=/nonexistent/chaveiro-test-bus");
        let error = calls.default_collection().unwrap_err();
        assert!(
            error.to_string().starts_with("(secret service ReadAlias default):"),
            "(connect to a missing bus): expected the call | received: {error}"
        );
    }
}
