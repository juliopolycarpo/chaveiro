// SPDX-License-Identifier: GPL-3.0-or-later

//! The fields the detail pane shows for each kind of item.
//!
//! `vault-items` names no field, so the pane shows the ones each kind has in the vault's
//! model, by the names `vault-get` takes (`docs/command-line.md`). Values that the item list
//! already carries (a login's user name and URIs, an SSH key's fingerprint) are shown
//! from it; every other value is fetched when the user asks for it, and not before.

use chaveiro_i18n::tr;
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
    /// Whether the daemon guards the value with `cli_gate`. A secret is masked until it
    /// is revealed, hides again by itself, and leaves the clipboard after a while.
    pub secret: bool,
    /// Where the value comes from.
    pub source: FieldSource,
    /// How it is laid out.
    pub look: FieldLook,
}

impl FieldSpec {
    /// The label the pane shows, in the language in use. A field of a name the window does
    /// not know is labelled with the name.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self.name {
            "username" => tr!("User name"),
            "password" => tr!("Password"),
            "totp" => tr!("One-time code"),
            "uri" => tr!("Website"),
            "notes" => tr!("Notes"),
            "card-number" => tr!("Card number"),
            "card-code" => tr!("Security code"),
            "ssn" => tr!("Social security number"),
            "passport-number" => tr!("Passport number"),
            "license-number" => tr!("Licence number"),
            "account-number" => tr!("Account number"),
            "pin" => tr!("PIN"),
            "fingerprint" => tr!("Fingerprint"),
            "public-key" => tr!("Public key"),
            other => other,
        }
    }
}

const fn secret(name: &'static str, look: FieldLook) -> FieldSpec {
    FieldSpec { name, secret: true, source: FieldSource::Daemon, look }
}

const NOTES: FieldSpec = secret("notes", FieldLook::Notes);

const LOGIN: [FieldSpec; 5] = [
    FieldSpec {
        name: "username",
        secret: false,
        source: FieldSource::Subtitle,
        look: FieldLook::Text,
    },
    secret("password", FieldLook::Code),
    secret("totp", FieldLook::Totp),
    FieldSpec { name: "uri", secret: false, source: FieldSource::Uris, look: FieldLook::Text },
    NOTES,
];

const CARD: [FieldSpec; 3] =
    [secret("card-number", FieldLook::Code), secret("card-code", FieldLook::Code), NOTES];

const IDENTITY: [FieldSpec; 4] = [
    secret("ssn", FieldLook::Code),
    secret("passport-number", FieldLook::Code),
    secret("license-number", FieldLook::Code),
    NOTES,
];

const BANK_ACCOUNT: [FieldSpec; 3] =
    [secret("account-number", FieldLook::Code), secret("pin", FieldLook::Code), NOTES];

const DRIVERS_LICENSE: [FieldSpec; 2] = [secret("license-number", FieldLook::Code), NOTES];

const PASSPORT: [FieldSpec; 2] = [secret("passport-number", FieldLook::Code), NOTES];

const SSH_KEY: [FieldSpec; 3] = [
    FieldSpec {
        name: "fingerprint",
        secret: false,
        source: FieldSource::Subtitle,
        look: FieldLook::Code,
    },
    // Not a secret, but not in the list either: fetched when asked, without a dialog.
    FieldSpec {
        name: "public-key",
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
pub fn item_type_words(item_type: VaultItemType) -> &'static str {
    match item_type {
        VaultItemType::Login => tr!("Login"),
        VaultItemType::SecureNote => tr!("Note"),
        VaultItemType::Card => tr!("Card"),
        VaultItemType::Identity => tr!("Identity"),
        VaultItemType::SshKey => tr!("SSH key"),
        VaultItemType::BankAccount => tr!("Bank account"),
        VaultItemType::DriversLicense => tr!("Driver's licence"),
        VaultItemType::Passport => tr!("Passport"),
        VaultItemType::Other => tr!("Item"),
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
