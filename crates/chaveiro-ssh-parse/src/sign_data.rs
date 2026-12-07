// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a sign request asks the key to sign: an SSH login, an `SSHSIG` signature, or
//! something else.

use crate::message::unexpected;
use crate::wire::{ParseError, Reader};

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
const METHOD_PUBLICKEY: &str = "publickey";
const METHOD_HOSTBOUND: &str = "publickey-hostbound-v00@openssh.com";

/// The login a key is asked to authenticate (RFC 4252 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuthRequest<'a> {
    /// Exchange hash of the SSH session being authenticated.
    pub session_id: &'a [u8],
    /// Login name on the server.
    pub user: &'a str,
    /// Requested service, `ssh-connection` in practice.
    pub service: &'a str,
    /// Signature algorithm, such as `rsa-sha2-512`.
    pub algorithm: &'a str,
    /// Public key the server will verify against, in SSH wire encoding.
    pub key_blob: &'a [u8],
    /// Host key of the server, present when the client used
    /// `publickey-hostbound-v00@openssh.com` (OpenSSH 8.9 or later).
    pub server_host_key: Option<&'a [u8]>,
}

/// The signature a key is asked to make for a file or message (`PROTOCOL.sshsig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSigRequest<'a> {
    /// Purpose of the signature: `git`, `file`, `email` and so on.
    pub namespace: &'a str,
    /// Hash applied to the message, `sha256` or `sha512`.
    pub hash_algorithm: &'a str,
    /// Hash of the message. The message itself never reaches the agent.
    pub message_hash: &'a [u8],
}

/// Classification of the `data` field of a sign request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignData<'a> {
    /// An SSH login.
    UserAuth(UserAuthRequest<'a>),
    /// A signature over a file or message, as made by `ssh-keygen -Y sign`.
    SshSig(SshSigRequest<'a>),
    /// Neither format. An agent with a policy should treat this as the riskiest case: the
    /// key is asked to sign bytes it cannot describe to the user.
    Unrecognized,
}

impl<'a> SignData<'a> {
    /// Classifies `data`. This never fails: bytes that match no known format, or match one
    /// only partly, are [`SignData::Unrecognized`].
    #[must_use]
    pub fn classify(data: &'a [u8]) -> Self {
        if let Some(body) = data.strip_prefix(SSHSIG_MAGIC) {
            return parse_sshsig(body).map_or(Self::Unrecognized, Self::SshSig);
        }
        parse_user_auth(data).map_or(Self::Unrecognized, Self::UserAuth)
    }
}

fn parse_sshsig(body: &[u8]) -> Result<SshSigRequest<'_>, ParseError> {
    let mut reader = Reader::new(body);
    let namespace = reader.utf8("sshsig namespace")?;
    let _reserved = reader.string("sshsig reserved")?;
    let hash_algorithm = reader.utf8("sshsig hash algorithm")?;
    let message_hash = reader.string("sshsig message hash")?;
    reader.finish("sshsig data")?;
    Ok(SshSigRequest { namespace, hash_algorithm, message_hash })
}

fn parse_user_auth(data: &[u8]) -> Result<UserAuthRequest<'_>, ParseError> {
    let mut reader = Reader::new(data);
    let session_id = reader.string("userauth session id")?;
    let message = reader.u8("userauth message number")?;
    if message != SSH_MSG_USERAUTH_REQUEST {
        return Err(unexpected(&reader, "userauth message number", "50", message.to_string()));
    }
    let user = reader.utf8("userauth user")?;
    let service = reader.utf8("userauth service")?;
    let method = reader.utf8("userauth method")?;
    let hostbound = match method {
        METHOD_PUBLICKEY => false,
        METHOD_HOSTBOUND => true,
        other => {
            return Err(unexpected(
                &reader,
                "userauth method",
                "publickey | publickey-hostbound-v00@openssh.com",
                other,
            ));
        }
    };
    if !reader.boolean("userauth has-signature flag")? {
        // A request without a signature is the client's key query; ssh never signs it.
        return Err(unexpected(&reader, "userauth has-signature flag", "true", "false"));
    }
    let algorithm = reader.utf8("userauth algorithm")?;
    let key_blob = reader.string("userauth key blob")?;
    let server_host_key =
        if hostbound { Some(reader.string("userauth server host key")?) } else { None };
    reader.finish("userauth data")?;
    Ok(UserAuthRequest { session_id, user, service, algorithm, key_blob, server_host_key })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    fn user_auth_data(method: &str, host_key: Option<&[u8]>) -> Vec<u8> {
        let mut data = Vec::new();
        let mut writer = Writer::new(&mut data);
        writer
            .string(b"SESSION-ID")
            .u8(50)
            .string(b"deploy")
            .string(b"ssh-connection")
            .string(method.as_bytes())
            .boolean(true)
            .string(b"ssh-ed25519")
            .string(b"PUBLIC-KEY");
        if let Some(host_key) = host_key {
            writer.string(host_key);
        }
        data
    }

    #[test]
    fn classifies_plain_publickey_login() {
        let data = user_auth_data("publickey", None);
        assert_eq!(
            SignData::classify(&data),
            SignData::UserAuth(UserAuthRequest {
                session_id: b"SESSION-ID",
                user: "deploy",
                service: "ssh-connection",
                algorithm: "ssh-ed25519",
                key_blob: b"PUBLIC-KEY",
                server_host_key: None,
            })
        );
    }

    #[test]
    fn classifies_hostbound_login_and_exposes_the_host_key() {
        let data = user_auth_data("publickey-hostbound-v00@openssh.com", Some(b"HOST-KEY"));
        let SignData::UserAuth(request) = SignData::classify(&data) else {
            panic!("expected UserAuth | received: other classification");
        };
        assert_eq!(request.server_host_key, Some(b"HOST-KEY".as_slice()));
    }

    #[test]
    fn hostbound_login_without_host_key_is_unrecognized() {
        let data = user_auth_data("publickey-hostbound-v00@openssh.com", None);
        assert_eq!(SignData::classify(&data), SignData::Unrecognized);
    }

    #[test]
    fn login_with_trailing_bytes_is_unrecognized() {
        // An attacker must not be able to append data to a blob that still displays as a
        // harmless login.
        let mut data = user_auth_data("publickey", None);
        data.push(0);
        assert_eq!(SignData::classify(&data), SignData::Unrecognized);
    }

    #[test]
    fn other_auth_methods_and_message_numbers_are_unrecognized() {
        assert_eq!(SignData::classify(&user_auth_data("password", None)), SignData::Unrecognized);

        let mut data = user_auth_data("publickey", None);
        data[14] = 51; // The message number follows the 4+10 byte session id.
        assert_eq!(SignData::classify(&data), SignData::Unrecognized);
    }

    #[test]
    fn classifies_sshsig() {
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"git").string(b"").string(b"sha512").string(&[7; 64]);
        assert_eq!(
            SignData::classify(&data),
            SignData::SshSig(SshSigRequest {
                namespace: "git",
                hash_algorithm: "sha512",
                message_hash: &[7; 64],
            })
        );
    }

    #[test]
    fn truncated_sshsig_is_unrecognized() {
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"git").string(b"");
        assert_eq!(SignData::classify(&data), SignData::Unrecognized);
    }

    #[test]
    fn arbitrary_bytes_are_unrecognized() {
        assert_eq!(SignData::classify(b""), SignData::Unrecognized);
        assert_eq!(SignData::classify(b"hello world"), SignData::Unrecognized);
    }
}
