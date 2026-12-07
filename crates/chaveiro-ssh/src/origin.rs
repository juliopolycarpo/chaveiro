// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a request came from, worked out from the transport and from the session binds the
//! client sent on the connection.
//!
//! `ssh` 8.9 and later tells the agent which SSH session a connection belongs to with
//! `session-bind@openssh.com`, once for the session it is about to authenticate and once
//! for every forwarded agent channel it opens. Each bind carries the server's host key and
//! a signature by that key over the session id, so a bind names a host that really took
//! part in the key exchange.
//!
//! A connection's binds therefore read as a path: zero or more forwarding hops, optionally
//! ending in the session being logged in to.

use std::fmt;

use chaveiro_ssh_parse::{SessionBind, SignData, is_certificate_algorithm, key_blob_algorithm};
use signature::Verifier;
use ssh_key::public::KeyData;
use ssh_key::{Certificate, HashAlg, PublicKey, Signature};

/// Most binds one connection may hold, the limit OpenSSH's agent uses.
const MAX_BINDS: usize = 16;

/// How a connection physically reached the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// The agent's own socket or pipe.
    Local,
    /// The pipe reserved for the WSL relay.
    Wsl,
}

/// A host identified by its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKey {
    /// The key in SSH wire encoding. For a host certificate this is the certificate.
    pub blob: Vec<u8>,
    /// `SHA256:...` fingerprint of the host's public key.
    pub fingerprint: String,
    /// For a host certificate: the certificate authority's key in wire encoding and the
    /// host names the certificate is valid for.
    pub certificate: Option<HostCertificate>,
}

/// The parts of a host certificate that name the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCertificate {
    /// The signing authority's public key in SSH wire encoding.
    pub authority_blob: Vec<u8>,
    /// Host names the certificate lists.
    pub principals: Vec<String>,
}

impl HostKey {
    /// Parses a plain host key or a host certificate, without verifying anything.
    pub fn parse(blob: &[u8]) -> Result<Self, BindError> {
        let unsupported = |error: ssh_key::Error| BindError::UnsupportedHostKey(error.to_string());
        let algorithm =
            key_blob_algorithm(blob).map_err(|error| BindError::Malformed(error.to_string()))?;
        let (key_data, certificate) = if is_certificate_algorithm(algorithm) {
            let certificate = Certificate::from_bytes(blob).map_err(unsupported)?;
            let authority = PublicKey::from(certificate.signature_key().clone());
            let details = HostCertificate {
                authority_blob: authority.to_bytes().map_err(unsupported)?,
                principals: certificate.valid_principals().to_vec(),
            };
            (certificate.public_key().clone(), Some(details))
        } else {
            (PublicKey::from_bytes(blob).map_err(unsupported)?.key_data().clone(), None)
        };
        Ok(Self {
            blob: blob.to_vec(),
            fingerprint: key_data.fingerprint(HashAlg::Sha256).to_string(),
            certificate,
        })
    }

    fn key_data(&self) -> Result<KeyData, BindError> {
        let unsupported = |error: ssh_key::Error| BindError::UnsupportedHostKey(error.to_string());
        if self.certificate.is_some() {
            Ok(Certificate::from_bytes(&self.blob).map_err(unsupported)?.public_key().clone())
        } else {
            Ok(PublicKey::from_bytes(&self.blob).map_err(unsupported)?.key_data().clone())
        }
    }
}

/// Why a session bind was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    /// The extension body does not decode.
    Malformed(String),
    /// The host key is of a kind this build cannot verify.
    UnsupportedHostKey(String),
    /// The signature over the session id does not verify under the host key.
    BadSignature,
    /// The connection already holds the maximum number of binds.
    TooMany,
    /// The session id was already bound on this connection.
    DuplicateSession,
    /// A bind arrived after the bind of the session being logged in to. Nothing legitimate
    /// extends a path past its destination.
    AfterDestination,
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "malformed bind: {reason}"),
            Self::UnsupportedHostKey(reason) => write!(f, "unsupported host key: {reason}"),
            Self::BadSignature => f.write_str("the host key did not sign the session id"),
            Self::TooMany => write!(f, "more than {MAX_BINDS} binds on one connection"),
            Self::DuplicateSession => f.write_str("the session id is already bound"),
            Self::AfterDestination => f.write_str("a bind followed the login session's bind"),
        }
    }
}

impl std::error::Error for BindError {}

#[derive(Debug, Clone)]
struct Bind {
    host: HostKey,
    session_id: Vec<u8>,
    is_forwarding: bool,
}

/// The path a request took to reach the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// A process on this machine, or inside WSL when the transport is the relay.
    Direct(Transport),
    /// Through agent forwarding. `hops` lists the forwarding hosts, nearest first; the
    /// requesting process runs on the last one.
    Forwarded {
        /// The transport the first hop's `ssh` used.
        transport: Transport,
        /// The forwarding hosts.
        hops: Vec<HostKey>,
    },
    /// The client sent nothing that tells local from forwarded.
    Unknown,
}

/// What the key is asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// Log in to an SSH server.
    Login {
        /// Login name on the server.
        user: String,
        /// The server, when a bind or the request names its key.
        host: Option<HostKey>,
        /// True when `host` comes from a verified bind rather than from the request alone.
        host_verified: bool,
    },
    /// Sign a file or message.
    Signature {
        /// The `SSHSIG` namespace, such as `git`.
        namespace: String,
    },
    /// Sign bytes of no known format.
    Unrecognized,
}

/// A classified sign request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classified {
    /// Where it came from.
    pub route: Route,
    /// What it is for.
    pub purpose: Purpose,
}

/// A sign request that contradicts the binds on its connection. These are refused without
/// asking the user: an honest client never produces them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// The login blob names a different key than the sign request.
    KeyMismatch,
    /// The login is for a session other than the one bound for login.
    SessionMismatch,
    /// The login blob names a server host key other than the bound one.
    HostKeyMismatch,
}

impl Violation {
    /// Stable identifier for the audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyMismatch => "key-mismatch",
            Self::SessionMismatch => "session-mismatch",
            Self::HostKeyMismatch => "host-key-mismatch",
        }
    }
}

/// The session binds of one agent connection.
#[derive(Debug, Default)]
pub struct SessionBinds {
    binds: Vec<Bind>,
    // Set when a bind was refused. A connection that sent a bad bind is no longer
    // classified from its good ones.
    tainted: bool,
}

impl SessionBinds {
    /// Verifies and records a `session-bind@openssh.com` request body.
    pub fn record(&mut self, contents: &[u8]) -> Result<(), BindError> {
        let result = self.verify(contents);
        match result {
            Ok(bind) => {
                self.binds.push(bind);
                Ok(())
            }
            Err(error) => {
                self.tainted = true;
                Err(error)
            }
        }
    }

    fn verify(&self, contents: &[u8]) -> Result<Bind, BindError> {
        let bind = SessionBind::parse(contents)
            .map_err(|error| BindError::Malformed(error.to_string()))?;
        if self.binds.len() >= MAX_BINDS {
            return Err(BindError::TooMany);
        }
        if self.binds.iter().any(|existing| existing.session_id == bind.session_id) {
            return Err(BindError::DuplicateSession);
        }
        if self.binds.last().is_some_and(|last| !last.is_forwarding) {
            return Err(BindError::AfterDestination);
        }
        let host = HostKey::parse(bind.host_key_blob)?;
        let signature = Signature::try_from(bind.signature_blob)
            .map_err(|error| BindError::Malformed(error.to_string()))?;
        host.key_data()?
            .verify(bind.session_id, &signature)
            .map_err(|_| BindError::BadSignature)?;
        Ok(Bind { host, session_id: bind.session_id.to_vec(), is_forwarding: bind.is_forwarding })
    }

    /// Classifies a sign request on this connection.
    ///
    /// `peer_is_ssh_client` says whether the connected process is an `ssh` client. Without
    /// binds it separates the two things an unbound signature request can be: a local tool
    /// such as `ssh-keygen -Y sign` talking to the agent directly, or an old `ssh` relaying
    /// a request from a remote host.
    pub fn classify(
        &self,
        transport: Transport,
        requested_key_blob: &[u8],
        data: &SignData<'_>,
        peer_is_ssh_client: bool,
    ) -> Result<Classified, Violation> {
        if let SignData::UserAuth(login) = data
            && login.key_blob != requested_key_blob
        {
            return Err(Violation::KeyMismatch);
        }
        let claimed_host = |blob: Option<&[u8]>| blob.and_then(|blob| HostKey::parse(blob).ok());

        if self.tainted {
            return Ok(Classified {
                route: Route::Unknown,
                purpose: purpose_without_bind(data, claimed_host),
            });
        }
        let Some((last, earlier)) = self.binds.split_last() else {
            let route = match data {
                SignData::SshSig(_) if !peer_is_ssh_client => Route::Direct(transport),
                _ => Route::Unknown,
            };
            return Ok(Classified { route, purpose: purpose_without_bind(data, claimed_host) });
        };

        if last.is_forwarding {
            // Every bind is a hop: the request was made on the far end of the path, by a
            // client that bound no session of its own.
            let hops = self.binds.iter().map(|bind| bind.host.clone()).collect();
            return Ok(Classified {
                route: Route::Forwarded { transport, hops },
                purpose: purpose_without_bind(data, claimed_host),
            });
        }

        // The last bind is a session about to be logged in to. Only a login for exactly
        // that session belongs on this connection.
        let SignData::UserAuth(login) = data else {
            return Ok(Classified {
                route: Route::Unknown,
                purpose: purpose_without_bind(data, claimed_host),
            });
        };
        if login.session_id != last.session_id {
            return Err(Violation::SessionMismatch);
        }
        if login.server_host_key.is_some_and(|claimed| claimed != last.host.blob) {
            return Err(Violation::HostKeyMismatch);
        }
        let route = if earlier.is_empty() {
            Route::Direct(transport)
        } else {
            Route::Forwarded {
                transport,
                hops: earlier.iter().map(|bind| bind.host.clone()).collect(),
            }
        };
        Ok(Classified {
            route,
            purpose: Purpose::Login {
                user: login.user.to_owned(),
                host: Some(last.host.clone()),
                host_verified: true,
            },
        })
    }
}

fn purpose_without_bind(
    data: &SignData<'_>,
    claimed_host: impl Fn(Option<&[u8]>) -> Option<HostKey>,
) -> Purpose {
    match data {
        SignData::UserAuth(login) => Purpose::Login {
            user: login.user.to_owned(),
            host: claimed_host(login.server_host_key),
            host_verified: false,
        },
        SignData::SshSig(signature) => {
            Purpose::Signature { namespace: signature.namespace.to_owned() }
        }
        SignData::Unrecognized => Purpose::Unrecognized,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;
    use std::path::Path;

    use chaveiro_ssh_parse::wire::Writer;
    use signature::Signer;
    use ssh_key::PrivateKey;

    use super::*;
    use crate::key::tests::fixture_public_blob;

    pub(crate) fn host_private_key(name: &str) -> PrivateKey {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
        PrivateKey::from_openssh(fs::read_to_string(path).unwrap()).unwrap()
    }

    /// Builds a session-bind body the way `ssh` does: the host key, the session id and the
    /// host's signature over that id.
    pub(crate) fn bind_contents(host: &str, session_id: &[u8], is_forwarding: bool) -> Vec<u8> {
        let host_key = host_private_key(host);
        let signature: Signature = host_key.key_data().try_sign(session_id).unwrap();
        let mut contents = Vec::new();
        Writer::new(&mut contents)
            .string(&host_key.public_key().to_bytes().unwrap())
            .string(session_id)
            .string(&Vec::try_from(signature).unwrap())
            .boolean(is_forwarding);
        contents
    }

    pub(crate) fn login_data(
        session_id: &[u8],
        user: &str,
        key_blob: &[u8],
        host_key: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        let mut writer = Writer::new(&mut data);
        writer
            .string(session_id)
            .u8(50)
            .string(user.as_bytes())
            .string(b"ssh-connection")
            .string(if host_key.is_some() {
                b"publickey-hostbound-v00@openssh.com"
            } else {
                b"publickey".as_slice()
            })
            .boolean(true)
            .string(b"ssh-ed25519")
            .string(key_blob);
        if let Some(host_key) = host_key {
            writer.string(host_key);
        }
        data
    }

    pub(crate) fn sshsig_data(namespace: &str) -> Vec<u8> {
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data)
            .string(namespace.as_bytes())
            .string(b"")
            .string(b"sha512")
            .string(&[9; 64]);
        data
    }

    fn user_key() -> Vec<u8> {
        fixture_public_blob("id_ed25519")
    }

    fn host_blob(name: &str) -> Vec<u8> {
        host_private_key(name).public_key().to_bytes().unwrap()
    }

    fn classify(
        binds: &SessionBinds,
        data: &[u8],
        peer_is_ssh: bool,
    ) -> Result<Classified, Violation> {
        binds.classify(Transport::Local, &user_key(), &SignData::classify(data), peer_is_ssh)
    }

    #[test]
    fn local_login_is_a_direct_route_to_the_bound_host() {
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"session-1", false)).unwrap();
        let host = host_blob("host_ed25519");
        let data = login_data(b"session-1", "deploy", &user_key(), Some(&host));

        let classified = classify(&binds, &data, true).unwrap();
        assert_eq!(classified.route, Route::Direct(Transport::Local));
        let Purpose::Login { user, host: Some(bound), host_verified } = classified.purpose else {
            panic!("expected Purpose::Login with a host | received: other");
        };
        assert_eq!(user, "deploy");
        assert_eq!(bound.blob, host);
        assert!(bound.fingerprint.starts_with("SHA256:"));
        assert!(host_verified);
    }

    #[test]
    fn login_without_the_hostbound_method_still_takes_the_host_from_the_bind() {
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_rsa", b"session-1", false)).unwrap();
        let data = login_data(b"session-1", "deploy", &user_key(), None);
        let classified = classify(&binds, &data, true).unwrap();
        assert!(matches!(
            classified.purpose,
            Purpose::Login { host: Some(ref host), host_verified: true, .. } if host.blob == host_blob("host_rsa")
        ));
    }

    #[test]
    fn wsl_transport_marks_a_direct_route_as_wsl() {
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"s", false)).unwrap();
        let data = login_data(b"s", "deploy", &user_key(), None);
        let classified =
            binds.classify(Transport::Wsl, &user_key(), &SignData::classify(&data), true).unwrap();
        assert_eq!(classified.route, Route::Direct(Transport::Wsl));
    }

    #[test]
    fn forwarded_login_lists_the_hops_and_the_destination() {
        // ssh -A hop, then ssh target on hop.
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"to-hop", true)).unwrap();
        binds.record(&bind_contents("host_rsa", b"to-target", false)).unwrap();
        let data = login_data(b"to-target", "root", &user_key(), Some(&host_blob("host_rsa")));

        let classified = classify(&binds, &data, true).unwrap();
        let Route::Forwarded { transport: Transport::Local, hops } = classified.route else {
            panic!("expected Route::Forwarded | received: other");
        };
        assert_eq!(hops.len(), 1);
        assert_eq!(hops[0].blob, host_blob("host_ed25519"));
        assert!(matches!(
            classified.purpose,
            Purpose::Login { host: Some(ref host), host_verified: true, .. } if host.blob == host_blob("host_rsa")
        ));
    }

    #[test]
    fn forwarded_signature_is_attributed_to_the_hop() {
        // ssh -A hop, then ssh-keygen -Y sign on hop.
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"to-hop", true)).unwrap();
        let classified = classify(&binds, &sshsig_data("git"), true).unwrap();
        assert!(matches!(classified.route, Route::Forwarded { ref hops, .. } if hops.len() == 1));
        assert_eq!(classified.purpose, Purpose::Signature { namespace: "git".into() });
    }

    #[test]
    fn forwarded_login_from_an_old_remote_client_has_an_unverified_destination() {
        // The hop's ssh predates session binds: only the forwarding bind exists.
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"to-hop", true)).unwrap();
        let data = login_data(b"elsewhere", "root", &user_key(), None);
        let classified = classify(&binds, &data, true).unwrap();
        assert!(matches!(classified.route, Route::Forwarded { .. }));
        assert_eq!(
            classified.purpose,
            Purpose::Login { user: "root".into(), host: None, host_verified: false }
        );
    }

    #[test]
    fn unbound_signature_is_local_only_when_the_peer_is_not_ssh() {
        let binds = SessionBinds::default();
        let data = sshsig_data("git");
        assert_eq!(classify(&binds, &data, false).unwrap().route, Route::Direct(Transport::Local));
        assert_eq!(classify(&binds, &data, true).unwrap().route, Route::Unknown);
    }

    #[test]
    fn unbound_login_and_unbound_unknown_data_have_an_unknown_route() {
        let binds = SessionBinds::default();
        let login = login_data(b"s", "deploy", &user_key(), Some(&host_blob("host_ed25519")));
        let classified = classify(&binds, &login, false).unwrap();
        assert_eq!(classified.route, Route::Unknown);
        // The host is what the client claims, shown as such.
        assert!(matches!(
            classified.purpose,
            Purpose::Login { host: Some(_), host_verified: false, .. }
        ));

        let classified = classify(&binds, b"arbitrary bytes", false).unwrap();
        assert_eq!(
            classified,
            Classified { route: Route::Unknown, purpose: Purpose::Unrecognized }
        );
    }

    #[test]
    fn signature_on_a_login_connection_has_an_unknown_route() {
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"s", false)).unwrap();
        assert_eq!(classify(&binds, &sshsig_data("git"), true).unwrap().route, Route::Unknown);
    }

    #[test]
    fn login_for_another_key_session_or_host_is_a_violation() {
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"session-1", false)).unwrap();
        let host = host_blob("host_ed25519");

        let other_key =
            login_data(b"session-1", "deploy", &fixture_public_blob("id_rsa"), Some(&host));
        assert_eq!(classify(&binds, &other_key, true), Err(Violation::KeyMismatch));

        let other_session = login_data(b"session-2", "deploy", &user_key(), Some(&host));
        assert_eq!(classify(&binds, &other_session, true), Err(Violation::SessionMismatch));

        let other_host =
            login_data(b"session-1", "deploy", &user_key(), Some(&host_blob("host_rsa")));
        assert_eq!(classify(&binds, &other_host, true), Err(Violation::HostKeyMismatch));
    }

    #[test]
    fn key_mismatch_is_a_violation_even_without_binds() {
        let binds = SessionBinds::default();
        let data = login_data(b"s", "deploy", &fixture_public_blob("id_rsa"), None);
        assert_eq!(classify(&binds, &data, false), Err(Violation::KeyMismatch));
    }

    #[test]
    fn bind_with_a_signature_by_another_key_is_refused_and_taints_the_connection() {
        let mut contents = Vec::new();
        let signer = host_private_key("host_rsa");
        let signature: Signature = signer.key_data().try_sign(b"session-1").unwrap();
        Writer::new(&mut contents)
            .string(&host_blob("host_ed25519"))
            .string(b"session-1")
            .string(&Vec::try_from(signature).unwrap())
            .boolean(false);

        let mut binds = SessionBinds::default();
        assert_eq!(binds.record(&contents), Err(BindError::BadSignature));

        // A later valid bind does not restore trust in the connection.
        binds.record(&bind_contents("host_ed25519", b"session-2", false)).unwrap();
        let data = login_data(b"session-2", "deploy", &user_key(), None);
        assert_eq!(classify(&binds, &data, true).unwrap().route, Route::Unknown);
    }

    #[test]
    fn bind_signature_over_another_session_id_is_refused() {
        let mut contents = bind_contents("host_ed25519", b"session-1", false);
        // Flip one byte of the session id (after the host key string).
        let host_len = host_blob("host_ed25519").len();
        contents[4 + host_len + 4] ^= 1;
        assert_eq!(SessionBinds::default().record(&contents), Err(BindError::BadSignature));
    }

    #[test]
    fn duplicate_session_and_binds_past_the_destination_are_refused() {
        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"s1", true)).unwrap();
        assert_eq!(
            binds.record(&bind_contents("host_rsa", b"s1", false)),
            Err(BindError::DuplicateSession)
        );

        let mut binds = SessionBinds::default();
        binds.record(&bind_contents("host_ed25519", b"s1", false)).unwrap();
        assert_eq!(
            binds.record(&bind_contents("host_rsa", b"s2", true)),
            Err(BindError::AfterDestination)
        );
    }

    #[test]
    fn bind_count_is_limited() {
        let mut binds = SessionBinds::default();
        for index in 0..MAX_BINDS {
            binds
                .record(&bind_contents("host_ed25519", format!("s{index}").as_bytes(), true))
                .unwrap();
        }
        assert_eq!(
            binds.record(&bind_contents("host_ed25519", b"one-more", true)),
            Err(BindError::TooMany)
        );
    }

    #[test]
    fn malformed_bind_and_unsupported_host_key_are_refused() {
        let mut binds = SessionBinds::default();
        assert!(matches!(binds.record(b"junk"), Err(BindError::Malformed(_))));

        let mut contents = Vec::new();
        Writer::new(&mut contents)
            .string(b"\0\0\0\x07unknown")
            .string(b"s")
            .string(b"sig")
            .boolean(false);
        let error = SessionBinds::default().record(&contents).unwrap_err();
        assert!(
            matches!(error, BindError::UnsupportedHostKey(_) | BindError::Malformed(_)),
            "received: {error:?}"
        );
    }

    #[test]
    fn violations_have_stable_audit_names() {
        assert_eq!(Violation::KeyMismatch.as_str(), "key-mismatch");
        assert_eq!(Violation::SessionMismatch.as_str(), "session-mismatch");
        assert_eq!(Violation::HostKeyMismatch.as_str(), "host-key-mismatch");
    }
}
