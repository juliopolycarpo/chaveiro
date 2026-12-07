// SPDX-License-Identifier: GPL-3.0-or-later

//! The audit trail: one record for every signature, secret release and refusal.

use serde::{Deserialize, Serialize};

/// What was attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditAction {
    /// A signature with an SSH key.
    Sign,
    /// The release of a secret field of a vault item.
    Reveal,
    /// An explicit unlock of a key or of the vault.
    Unlock,
    /// A lock, by the user, a timeout or a session event.
    Lock,
    /// A request to add or remove keys or to lock the agent through the ssh-agent
    /// protocol. These are always refused.
    Mutate,
}

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditOutcome {
    /// Done.
    Allowed,
    /// The user said no, or did not answer in time.
    Denied,
    /// Policy or protocol rules refused it before, or instead of, asking the user.
    Refused,
    /// It was approved but failed.
    Failed,
}

/// The process behind a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditProcess {
    /// Process id.
    pub pid: u32,
    /// Executable name.
    pub name: String,
    /// Full path of the executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// Names of the parent, grandparent and so on, nearest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<String>,
}

/// One audit record. The sink that writes it adds the timestamp.
///
/// Records hold names, fingerprints and hosts in clear text, and never a secret: they are
/// meant to be read with `chaveiro log` and in the GUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// What was attempted.
    pub action: AuditAction,
    /// How it ended.
    pub outcome: AuditOutcome,
    /// Why, for anything but a plain success: `origin-not-allowed`, `user-denied`,
    /// `timeout`, `sha1-refused` and so on. Stable identifiers, not prose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Name of the key or item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// `SHA256:...` fingerprint of the key, or the id of the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    /// What the secret was used for: `login root`, `signature git`, `unrecognized`, or
    /// the name of a revealed field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// The host being logged in to, by name or fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Where the request came from: `local`, `wsl`, `unknown`, `forwarded:<host>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// How the user approved: `none`, `confirm`, `passphrase`, `master-password`, `burst`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<String>,
    /// The requesting process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<AuditProcess>,
}

impl AuditEvent {
    /// A record with only the action and outcome set.
    #[must_use]
    pub const fn new(action: AuditAction, outcome: AuditOutcome) -> Self {
        Self {
            action,
            outcome,
            reason: None,
            subject: None,
            subject_id: None,
            purpose: None,
            host: None,
            origin: None,
            approval: None,
            process: None,
        }
    }
}

/// Receives audit records. Implementations must not block for long: the agent calls this
/// on the thread that serves the request.
pub trait AuditSink: Send + Sync {
    /// Stores one record.
    fn record(&self, event: AuditEvent);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_record_serializes_to_two_fields() {
        let event = AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed);
        assert_eq!(
            serde_json::to_string(&event).unwrap(),
            r#"{"action":"lock","outcome":"allowed"}"#
        );
    }

    #[test]
    fn full_record_round_trips() {
        let event = AuditEvent {
            reason: Some("origin-not-allowed".into()),
            subject: Some("infra".into()),
            subject_id: Some("SHA256:abc".into()),
            purpose: Some("login root".into()),
            host: Some("web1.example.com".into()),
            origin: Some("forwarded:hop".into()),
            approval: Some("confirm".into()),
            process: Some(AuditProcess {
                pid: 7,
                name: "ssh".into(),
                executable: Some("/usr/bin/ssh".into()),
                ancestors: vec!["git".into()],
            }),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused)
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(
            json.starts_with(
                r#"{"action":"sign","outcome":"refused","reason":"origin-not-allowed""#
            )
        );
        assert_eq!(serde_json::from_str::<AuditEvent>(&json).unwrap(), event);
    }
}
