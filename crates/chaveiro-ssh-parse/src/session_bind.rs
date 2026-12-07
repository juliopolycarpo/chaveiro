// SPDX-License-Identifier: MIT OR Apache-2.0

//! The `session-bind@openssh.com` agent extension (OpenSSH `PROTOCOL.agent` §1).

use crate::wire::{ParseError, Reader};

/// Name of the extension, as sent in the extension request.
pub const SESSION_BIND_EXTENSION: &str = "session-bind@openssh.com";

/// A binding between an agent connection and one SSH session.
///
/// `ssh` 8.9 and later sends this on every agent connection it opens, once per session that
/// will use the connection. It lets the agent tell a local login from a forwarded one and
/// name the host a forwarded request comes through.
///
/// Parsing does not verify anything. Before trusting the binding, check that `signature` is
/// a valid signature by `host_key_blob` over `session_id`: that proves the host took part in
/// the key exchange that produced the session id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBind<'a> {
    /// Host key of the server end of the session, in SSH wire encoding.
    pub host_key_blob: &'a [u8],
    /// Exchange hash of the session.
    pub session_id: &'a [u8],
    /// The server's signature over `session_id`, in SSH wire encoding.
    pub signature_blob: &'a [u8],
    /// True when the connection is a forwarded agent channel, false when the session will
    /// authenticate the user to that host.
    pub is_forwarding: bool,
}

impl<'a> SessionBind<'a> {
    /// Decodes the extension body (the bytes after the extension name).
    pub fn parse(contents: &'a [u8]) -> Result<Self, ParseError> {
        let mut reader = Reader::new(contents);
        let host_key_blob = reader.string("session-bind host key")?;
        let session_id = reader.string("session-bind session id")?;
        let signature_blob = reader.string("session-bind signature")?;
        let is_forwarding = reader.boolean("session-bind forwarding flag")?;
        reader.finish("session-bind")?;
        Ok(Self { host_key_blob, session_id, signature_blob, is_forwarding })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{ParseErrorKind, Writer};

    fn contents(is_forwarding: bool) -> Vec<u8> {
        let mut contents = Vec::new();
        Writer::new(&mut contents)
            .string(b"HOST-KEY")
            .string(b"SESSION")
            .string(b"SIGNATURE")
            .boolean(is_forwarding);
        contents
    }

    #[test]
    fn parses_every_field() {
        assert_eq!(
            SessionBind::parse(&contents(true)).unwrap(),
            SessionBind {
                host_key_blob: b"HOST-KEY",
                session_id: b"SESSION",
                signature_blob: b"SIGNATURE",
                is_forwarding: true,
            }
        );
        assert!(!SessionBind::parse(&contents(false)).unwrap().is_forwarding);
    }

    #[test]
    fn missing_forwarding_flag_is_truncation() {
        let mut body = contents(true);
        body.pop();
        let error = SessionBind::parse(&body).unwrap_err();
        assert_eq!(error.field, "session-bind forwarding flag");
        assert_eq!(error.kind, ParseErrorKind::Truncated { needed: 1, remaining: 0 });
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut body = contents(false);
        body.push(9);
        let error = SessionBind::parse(&body).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::TrailingBytes { remaining: 1 });
    }
}
