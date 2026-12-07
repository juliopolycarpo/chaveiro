// SPDX-License-Identifier: GPL-3.0-or-later

//! The policy of an SSH key item, from its `chaveiro.*` custom fields.

use std::collections::BTreeSet;
use std::str::FromStr;

use chaveiro_core::policy::{Gate, KeyPolicy, OriginRule, PromptMode, RelockEvent, Retention};

/// Custom field names that carry policy start with this.
pub(crate) const POLICY_FIELD_PREFIX: &str = "chaveiro.";

/// Builds the policy of an SSH key item from its `chaveiro.*` fields, given as (name,
/// value) pairs in item order.
///
/// Starts from [`KeyPolicy::vault_default`] and applies each field that parses; a field
/// that does not parse keeps the default for that setting and adds a warning. A later
/// field with the same name wins. A synced field may loosen the default (that is what it
/// is for); local configuration can only tighten the result, through
/// [`KeyPolicy::tightened_by`].
///
/// Fields: `gate`, `retain`, `max_retain`, `origins` and `relock_on` (comma-separated),
/// `prompt`, `burst` (`true` or `false`).
pub(crate) fn policy_from_fields(fields: &[(String, String)]) -> (KeyPolicy, Vec<String>) {
    let mut policy = KeyPolicy::vault_default();
    let mut warnings = Vec::new();
    let mut seen = BTreeSet::new();
    for (name, value) in fields {
        let Some(setting) = name.strip_prefix(POLICY_FIELD_PREFIX) else {
            continue;
        };
        if !seen.insert(setting) {
            warnings.push(format!(
                "({name}): expected one field of this name | received: several; the last one applies"
            ));
        }
        let value = value.trim();
        let outcome = match setting {
            "gate" => Gate::from_str(value).map(|gate| policy.gate = gate),
            "retain" => Retention::from_str(value).map(|retain| policy.retain = retain),
            "max_retain" => Retention::from_str(value).map(|max| policy.max_retain = max),
            "origins" => parse_list::<OriginRule>(value).and_then(|origins| {
                if origins.is_empty() {
                    Err("expected at least one origin | received: none".to_owned())
                } else {
                    policy.origins = origins;
                    Ok(())
                }
            }),
            "relock_on" => parse_list::<RelockEvent>(value)
                .map(|events| policy.relock_on = events.into_iter().collect()),
            "prompt" => PromptMode::from_str(value).map(|prompt| policy.prompt = prompt),
            "burst" => match value.to_ascii_lowercase().as_str() {
                "true" => Ok(true),
                "false" => Ok(false),
                _ => Err(format!("expected true | false | received: {value:?}")),
            }
            .map(|burst| policy.burst = burst),
            _ => Err(format!(
                "expected one of gate, retain, max_retain, origins, relock_on, prompt, burst | received: {setting:?}"
            )),
        };
        if let Err(error) = outcome {
            warnings.push(format!("({name}): {error}; the default applies"));
        }
    }

    if policy.retain > policy.max_retain {
        warnings.push(format!(
            "(chaveiro.retain): expected at most chaveiro.max_retain ({}) | received: {}; using {}",
            policy.max_retain, policy.retain, policy.max_retain
        ));
        policy.retain = policy.max_retain;
    }
    // A gate that asks for the secret on every use keeps nothing in memory, as in the
    // local configuration.
    if policy.gate.retypes_secret() {
        policy.retain = Retention::Never;
        policy.max_retain = Retention::Never;
    }
    (policy, warnings)
}

/// Parses a comma-separated list; blanks between commas are skipped.
fn parse_list<T: FromStr<Err = String>>(value: &str) -> Result<Vec<T>, String> {
    value.split(',').map(str::trim).filter(|item| !item.is_empty()).map(T::from_str).collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
    }

    #[test]
    fn no_fields_give_the_vault_default() {
        let (policy, warnings) = policy_from_fields(&fields(&[("notes", "x")]));
        assert_eq!(policy, KeyPolicy::vault_default());
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn every_field_applies() {
        let (policy, warnings) = policy_from_fields(&fields(&[
            ("chaveiro.gate", "none"),
            ("chaveiro.retain", "8h"),
            ("chaveiro.max_retain", "1d"),
            ("chaveiro.origins", "local, wsl,forwarded:*.example.com"),
            ("chaveiro.relock_on", "screen-lock,suspend"),
            ("chaveiro.prompt", "gui-only"),
            ("chaveiro.burst", "False"),
        ]));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(policy.gate, Gate::None);
        assert_eq!(policy.retain, Retention::For(Duration::from_secs(8 * 3600)));
        assert_eq!(policy.max_retain, Retention::For(Duration::from_secs(24 * 3600)));
        assert_eq!(
            policy.origins,
            [OriginRule::Local, OriginRule::Wsl, OriginRule::ForwardedHost("*.example.com".into())]
        );
        assert_eq!(
            policy.relock_on,
            BTreeSet::from([RelockEvent::ScreenLock, RelockEvent::Suspend])
        );
        assert_eq!(policy.prompt, PromptMode::GuiOnly);
        assert!(!policy.burst);
    }

    #[test]
    fn invalid_values_keep_the_default_and_warn() {
        let (policy, warnings) = policy_from_fields(&fields(&[
            ("chaveiro.gate", "strict"),
            ("chaveiro.origins", "local,remote"),
            ("chaveiro.burst", "maybe"),
            ("chaveiro.colour", "blue"),
            ("chaveiro.origins", " , "),
        ]));
        assert_eq!(policy, KeyPolicy::vault_default());
        assert_eq!(
            warnings,
            [
                "(chaveiro.gate): expected none | confirm | passphrase | master | received: \"strict\"; the default applies",
                "(chaveiro.origins): expected local | wsl | unknown | forwarded:<host pattern> | forwarded:SHA256:<fingerprint> | received: \"remote\"; the default applies",
                "(chaveiro.burst): expected true | false | received: \"maybe\"; the default applies",
                "(chaveiro.colour): expected one of gate, retain, max_retain, origins, relock_on, prompt, burst | received: \"colour\"; the default applies",
                "(chaveiro.origins): expected one field of this name | received: several; the last one applies",
                "(chaveiro.origins): expected at least one origin | received: none; the default applies",
            ]
        );
    }

    #[test]
    fn retention_is_clamped_and_retyping_gates_keep_nothing() {
        let (policy, warnings) = policy_from_fields(&fields(&[
            ("chaveiro.retain", "session"),
            ("chaveiro.max_retain", "1h"),
        ]));
        assert_eq!(policy.retain, Retention::For(Duration::from_secs(3600)));
        assert_eq!(
            warnings,
            [
                "(chaveiro.retain): expected at most chaveiro.max_retain (1h) | received: session; using 1h"
            ]
        );

        let (policy, _) =
            policy_from_fields(&fields(&[("chaveiro.gate", "master"), ("chaveiro.retain", "8h")]));
        assert_eq!(policy.gate, Gate::Master);
        assert_eq!((policy.retain, policy.max_retain), (Retention::Never, Retention::Never));
    }

    #[test]
    fn an_empty_relock_list_means_none() {
        let (policy, warnings) = policy_from_fields(&fields(&[("chaveiro.relock_on", "")]));
        assert!(policy.relock_on.is_empty() && warnings.is_empty());
    }
}
