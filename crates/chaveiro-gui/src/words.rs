// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's wording for what the daemon reports: times, key states, policies, and
//! the refusals a person can act on.

use chaveiro_proto::{ControlError, ErrorCode, SshKey, SshKeySource, SshKeyState};

use crate::daemon::DaemonError;

/// A span of time in at most two units: `45s`, `12m`, `3h 12m`, `2d 4h`, as the command
/// line writes it.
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

/// How fresh the copy of the vault is: "synced just now", "synced 5m ago".
#[must_use]
pub fn synced_words(seconds_ago: u64) -> String {
    if seconds_ago < 60 {
        "synced just now".to_owned()
    } else {
        format!("synced {} ago", human_duration(seconds_ago))
    }
}

/// A key's state: "Locked", "Unlocked · 7h 59m left", "Unlocked".
#[must_use]
pub fn key_state_words(key: &SshKey) -> String {
    match key.state {
        // Nothing locks a key file without a passphrase: the agent just has not read it.
        SshKeyState::Locked if key.passphrase == Some(false) => "No passphrase".to_owned(),
        SshKeyState::Locked => "Locked".to_owned(),
        SshKeyState::Unlocked { remaining_seconds: Some(seconds) } => {
            format!("Unlocked · {} left", human_duration(seconds))
        }
        SshKeyState::Unlocked { remaining_seconds: None } => "Unlocked".to_owned(),
    }
}

/// What every use of a key requires, in words.
#[must_use]
pub fn gate_words(gate: &str) -> String {
    match gate {
        "none" => "No approval".to_owned(),
        "confirm" => "One click per use".to_owned(),
        "passphrase" => "Passphrase every use".to_owned(),
        "master" => "Master password every use".to_owned(),
        other => other.to_owned(),
    }
}

/// How long a key stays unlocked once its secret is typed, in words.
#[must_use]
pub fn retention_words(retain: &str) -> String {
    match retain {
        "never" => "never kept unlocked".to_owned(),
        "session" => "kept unlocked until logout".to_owned(),
        duration => format!("kept unlocked {duration}"),
    }
}

/// The line under a key's name: its algorithm and where it lives.
#[must_use]
pub fn key_origin_words(key: &SshKey) -> String {
    let source = match key.source {
        SshKeySource::File => "key file",
        SshKeySource::Vault => "vault",
    };
    format!("{} · {source}", key.algorithm)
}

/// The policy of a key in one line: "One click per use · kept unlocked 8h".
#[must_use]
pub fn policy_words(key: &SshKey) -> String {
    let mut words =
        format!("{} · {}", gate_words(&key.policy.gate), retention_words(&key.policy.retain));
    if !key.policy.relock_on.is_empty() {
        words.push_str(" · locks on ");
        words.push_str(&key.policy.relock_on.join(", "));
    }
    words
}

/// Where requests for a key may come from: "local, forwarded:*.example.com".
#[must_use]
pub fn origins_words(key: &SshKey) -> String {
    if key.policy.origins.is_empty() { "nowhere".to_owned() } else { key.policy.origins.join(", ") }
}

/// What a refused vault action means for the person who asked, with the daemon's own
/// words when there is nothing better to say.
#[must_use]
pub fn refusal_words(doing: &str, error: &DaemonError) -> String {
    match error {
        DaemonError::NotRunning { .. } => format!("Could not {doing}: the agent is not running."),
        DaemonError::Refused(ControlError { code: ErrorCode::NotApproved, message, reason }) => {
            format!("Did not {doing}: {}.", not_approved_words(reason.as_deref(), message))
        }
        DaemonError::Refused(ControlError { code: ErrorCode::KdfChanged, message, .. }) => format!(
            "{message}\nNothing was sent to the server. If you changed these settings in the web vault \
             yourself, run `chaveiro vault login --accept-kdf-change`."
        ),
        DaemonError::Refused(ControlError { code: ErrorCode::UnknownRequest, .. }) => format!(
            "Could not {doing}: the agent is older than this window. Restart it: `chaveiro stop`, then start `chaveiro-agent`."
        ),
        DaemonError::Refused(ControlError { message, .. }) | DaemonError::Failed(message) => {
            format!("Could not {doing}: {message}")
        }
    }
}

/// Why an approval did not come, from the refusal's reason. A daemon older than reasons
/// sends none, and its message is read instead.
fn not_approved_words(reason: Option<&str>, message: &str) -> &'static str {
    match reason {
        Some("timeout") => "the dialog timed out",
        Some("too-many-attempts") => "the password was wrong too many times",
        Some("no-prompter") => "the agent could not show its dialog",
        Some("cancelled") => "the request was cancelled",
        Some("not-asked") => "it needs an approval in the agent's dialog",
        Some(_) => "the dialog was closed without approving",
        None if message.contains("timed out") || message.contains("no answer in time") => {
            "the dialog timed out"
        }
        None if message.contains("too many") => "the password was wrong too many times",
        None if message.contains("no way to ask") => "the agent could not show its dialog",
        None => "the dialog was closed without approving",
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::SshKeyPolicy;

    use super::*;

    #[test]
    fn durations_use_at_most_two_units() {
        assert_eq!(human_duration(45), "45s");
        assert_eq!(human_duration(720), "12m");
        assert_eq!(human_duration(3600), "1h");
        assert_eq!(human_duration(11_520), "3h 12m");
        assert_eq!(human_duration(172_800), "2d");
        assert_eq!(human_duration(187_200), "2d 4h");
    }

    #[test]
    fn a_fresh_sync_says_just_now() {
        assert_eq!(synced_words(5), "synced just now");
        assert_eq!(synced_words(300), "synced 5m ago");
    }

    fn sample_key() -> SshKey {
        SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            public_key: "ssh-ed25519 AAAA work".into(),
            source: SshKeySource::File,
            state: SshKeyState::Locked,
            passphrase: Some(true),
            policy: SshKeyPolicy {
                gate: "confirm".into(),
                retain: "8h".into(),
                max_retain: "session".into(),
                relock_on: vec!["screen-lock".into()],
                origins: vec!["local".into(), "forwarded:*.example.com".into()],
                gui_only: false,
                burst: true,
            },
        }
    }

    #[test]
    fn a_key_reads_as_its_state_origin_and_policy() {
        let key = sample_key();
        let in_state = |state| key_state_words(&SshKey { state, ..sample_key() });
        assert_eq!(in_state(SshKeyState::Locked), "Locked");
        assert_eq!(
            in_state(SshKeyState::Unlocked { remaining_seconds: Some(28_740) }),
            "Unlocked · 7h 59m left"
        );
        assert_eq!(in_state(SshKeyState::Unlocked { remaining_seconds: None }), "Unlocked");
        // An agent too old to say whether a passphrase protects the file.
        assert_eq!(key_state_words(&SshKey { passphrase: None, ..sample_key() }), "Locked");
        assert_eq!(
            key_state_words(&SshKey { passphrase: Some(false), ..sample_key() }),
            "No passphrase",
            "(key file nothing protects): expected no \"Locked\""
        );
        assert_eq!(key_origin_words(&key), "ED25519 · key file");
        assert_eq!(
            policy_words(&key),
            "One click per use · kept unlocked 8h · locks on screen-lock"
        );
        assert_eq!(origins_words(&key), "local, forwarded:*.example.com");
        let vault_key = SshKey {
            source: SshKeySource::Vault,
            policy: SshKeyPolicy {
                origins: Vec::new(),
                relock_on: Vec::new(),
                ..key.policy.clone()
            },
            ..key
        };
        assert_eq!(key_origin_words(&vault_key), "ED25519 · vault");
        assert_eq!(origins_words(&vault_key), "nowhere");
    }

    #[test]
    fn gates_and_retentions_have_words_and_unknown_ones_pass_through() {
        assert_eq!(gate_words("none"), "No approval");
        assert_eq!(gate_words("passphrase"), "Passphrase every use");
        assert_eq!(gate_words("master"), "Master password every use");
        assert_eq!(gate_words("hologram"), "hologram");
        assert_eq!(retention_words("never"), "never kept unlocked");
        assert_eq!(retention_words("session"), "kept unlocked until logout");
    }

    #[test]
    fn refusals_say_what_happened_in_plain_words() {
        let refused = |code, message: &str| DaemonError::Refused(ControlError::new(code, message));
        assert_eq!(
            refusal_words(
                "unlock",
                &refused(
                    ErrorCode::NotApproved,
                    "(vault unlock): expected the master password in the dialog | received: the dialog was denied"
                )
            ),
            "Did not unlock: the dialog was closed without approving."
        );
        assert_eq!(
            refusal_words(
                "unlock",
                &refused(ErrorCode::NotApproved, "x | received: no answer in time")
            ),
            "Did not unlock: the dialog timed out."
        );
        assert_eq!(
            refusal_words(
                "unlock",
                &refused(ErrorCode::NotApproved, "x | received: a wrong one too many times")
            ),
            "Did not unlock: the password was wrong too many times."
        );
        // A reason wins over the words of the message.
        let with_reason = |reason: &str| {
            DaemonError::Refused(
                ControlError::new(ErrorCode::NotApproved, "no answer in time").with_reason(reason),
            )
        };
        for (reason, words) in [
            ("user-denied", "Did not show it: the dialog was closed without approving."),
            ("timeout", "Did not show it: the dialog timed out."),
            ("too-many-attempts", "Did not show it: the password was wrong too many times."),
            ("no-prompter", "Did not show it: the agent could not show its dialog."),
            ("cancelled", "Did not show it: the request was cancelled."),
            ("not-asked", "Did not show it: it needs an approval in the agent's dialog."),
            ("from-the-future", "Did not show it: the dialog was closed without approving."),
        ] {
            assert_eq!(refusal_words("show it", &with_reason(reason)), words, "reason {reason}");
        }
        assert!(
            refusal_words("log in", &refused(ErrorCode::KdfChanged, "(server KDF): weaker"))
                .contains("--accept-kdf-change")
        );
        assert!(
            refusal_words("sync", &refused(ErrorCode::UnknownRequest, "x"))
                .contains("older than this window")
        );
        assert_eq!(
            refusal_words("sync", &refused(ErrorCode::Failed, "offline")),
            "Could not sync: offline"
        );
        assert_eq!(
            refusal_words("sync", &DaemonError::Failed("broken pipe".into())),
            "Could not sync: broken pipe"
        );
        assert_eq!(
            refusal_words("lock", &DaemonError::NotRunning { endpoint: "e".into() }),
            "Could not lock: the agent is not running."
        );
    }
}
