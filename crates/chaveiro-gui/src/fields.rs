// SPDX-License-Identifier: GPL-3.0-or-later

//! The fields the detail pane shows for each kind of item.
//!
//! `vault-items` names no field, so the pane shows the ones each kind has in the vault's
//! model, by the names `vault-get` takes (`docs/command-line.md`). Values that the item list
//! already carries (a login's user name and URIs, an SSH key's fingerprint) are shown
//! from it; every other value is fetched when the user asks for it, and not before.

use chaveiro_proto::VaultItemType;

/// Where a field's value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldSource {
    /// The item's subtitle in the list: a login's user name, an SSH key's fingerprint.
    Subtitle,
    /// The item's URIs in the list, one per line.
    Uris,
    /// A `vault-get` request, sent when the user asks.
    Daemon,
}

/// How a value is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldLook {
    /// One line of ordinary text.
    Text,
    /// One line in a fixed-width font: numbers, keys, fingerprints.
    Code,
    /// A one-time code with its countdown.
    Totp,
    /// Several lines.
    Notes,
}

/// One field of an item kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    /// The name `vault-get` takes.
    pub name: &'static str,
    /// The label the pane shows.
    pub label: &'static str,
    /// Whether the daemon guards the value with `cli_gate`. A secret is masked until it
    /// is revealed, hides again by itself, and leaves the clipboard after a while.
    pub secret: bool,
    /// Where the value comes from.
    pub source: FieldSource,
    /// How it is laid out.
    pub look: FieldLook,
}

const fn secret(name: &'static str, label: &'static str, look: FieldLook) -> FieldSpec {
    FieldSpec { name, label, secret: true, source: FieldSource::Daemon, look }
}

const NOTES: FieldSpec = secret("notes", "Notes", FieldLook::Notes);

const LOGIN: [FieldSpec; 5] = [
    FieldSpec {
        name: "username",
        label: "User name",
        secret: false,
        source: FieldSource::Subtitle,
        look: FieldLook::Text,
    },
    secret("password", "Password", FieldLook::Code),
    secret("totp", "One-time code", FieldLook::Totp),
    FieldSpec {
        name: "uri",
        label: "Website",
        secret: false,
        source: FieldSource::Uris,
        look: FieldLook::Text,
    },
    NOTES,
];

const CARD: [FieldSpec; 3] = [
    secret("card-number", "Card number", FieldLook::Code),
    secret("card-code", "Security code", FieldLook::Code),
    NOTES,
];

const IDENTITY: [FieldSpec; 4] = [
    secret("ssn", "Social security number", FieldLook::Code),
    secret("passport-number", "Passport number", FieldLook::Code),
    secret("license-number", "Licence number", FieldLook::Code),
    NOTES,
];

const BANK_ACCOUNT: [FieldSpec; 3] = [
    secret("account-number", "Account number", FieldLook::Code),
    secret("pin", "PIN", FieldLook::Code),
    NOTES,
];

const DRIVERS_LICENSE: [FieldSpec; 2] =
    [secret("license-number", "Licence number", FieldLook::Code), NOTES];

const PASSPORT: [FieldSpec; 2] =
    [secret("passport-number", "Passport number", FieldLook::Code), NOTES];

const SSH_KEY: [FieldSpec; 3] = [
    FieldSpec {
        name: "fingerprint",
        label: "Fingerprint",
        secret: false,
        source: FieldSource::Subtitle,
        look: FieldLook::Code,
    },
    // Not a secret, but not in the list either: fetched when asked, without a dialog.
    FieldSpec {
        name: "public-key",
        label: "Public key",
        secret: false,
        source: FieldSource::Daemon,
        look: FieldLook::Code,
    },
    NOTES,
];

const NOTES_ONLY: [FieldSpec; 1] = [NOTES];

/// The fields of an item of `item_type`, in the order the pane shows them.
#[must_use]
pub const fn fields_of(item_type: VaultItemType) -> &'static [FieldSpec] {
    match item_type {
        VaultItemType::Login => &LOGIN,
        VaultItemType::Card => &CARD,
        VaultItemType::Identity => &IDENTITY,
        VaultItemType::BankAccount => &BANK_ACCOUNT,
        VaultItemType::DriversLicense => &DRIVERS_LICENSE,
        VaultItemType::Passport => &PASSPORT,
        VaultItemType::SshKey => &SSH_KEY,
        VaultItemType::SecureNote | VaultItemType::Other => &NOTES_ONLY,
    }
}

/// The kind of item in a word or two, for the detail pane.
#[must_use]
pub const fn item_type_words(item_type: VaultItemType) -> &'static str {
    match item_type {
        VaultItemType::Login => "Login",
        VaultItemType::SecureNote => "Note",
        VaultItemType::Card => "Card",
        VaultItemType::Identity => "Identity",
        VaultItemType::SshKey => "SSH key",
        VaultItemType::BankAccount => "Bank account",
        VaultItemType::DriversLicense => "Driver's licence",
        VaultItemType::Passport => "Passport",
        VaultItemType::Other => "Item",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERY_TYPE: [VaultItemType; 9] = [
        VaultItemType::Login,
        VaultItemType::SecureNote,
        VaultItemType::Card,
        VaultItemType::Identity,
        VaultItemType::SshKey,
        VaultItemType::BankAccount,
        VaultItemType::DriversLicense,
        VaultItemType::Passport,
        VaultItemType::Other,
    ];

    /// The field names `docs/command-line.md` lists for `vault get`.
    const DOCUMENTED_FIELDS: [&str; 14] = [
        "username",
        "uri",
        "password",
        "totp",
        "card-number",
        "card-code",
        "ssn",
        "passport-number",
        "license-number",
        "account-number",
        "pin",
        "public-key",
        "fingerprint",
        "notes",
    ];

    #[test]
    fn every_kind_shows_notes_last_and_only_documented_field_names() {
        for item_type in EVERY_TYPE {
            let fields = fields_of(item_type);
            assert_eq!(
                fields.last().map(|field| field.name),
                Some("notes"),
                "({item_type:?}): expected notes as the last field | received: {fields:?}"
            );
            for field in fields {
                assert!(
                    DOCUMENTED_FIELDS.contains(&field.name),
                    "({item_type:?}): expected a field `vault get` takes | received: {}",
                    field.name
                );
            }
        }
    }

    #[test]
    fn only_the_documented_plain_fields_are_not_secret() {
        let plain: Vec<&str> = EVERY_TYPE
            .iter()
            .flat_map(|item_type| fields_of(*item_type))
            .filter(|field| !field.secret)
            .map(|field| field.name)
            .collect();
        assert_eq!(plain, ["username", "uri", "fingerprint", "public-key"]);
    }

    #[test]
    fn values_from_the_list_are_never_fetched_and_secrets_always_are() {
        for field in EVERY_TYPE.iter().flat_map(|item_type| fields_of(*item_type)) {
            if field.secret {
                assert_eq!(field.source, FieldSource::Daemon, "field {}", field.name);
            }
        }
        let login = fields_of(VaultItemType::Login);
        assert_eq!(login.first().map(|field| field.source), Some(FieldSource::Subtitle));
    }

    #[test]
    fn every_kind_has_words() {
        for item_type in EVERY_TYPE {
            assert!(!item_type_words(item_type).is_empty(), "{item_type:?}");
        }
        assert_eq!(item_type_words(VaultItemType::DriversLicense), "Driver's licence");
    }
}
