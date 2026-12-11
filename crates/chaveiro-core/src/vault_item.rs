// SPDX-License-Identifier: GPL-3.0-or-later

//! The shapes of a vault item that every source shares: what kind it is, what its custom
//! fields are called, and how one of its secrets is named.
//!
//! They describe what a list shows and what a client may ask for, never a value. How a
//! source stores an item, and how it decrypts one, stays with the source.
//!
//! The kinds and their numbers are the Bitwarden client API's, which had them first; a
//! source with another model maps its entries onto them.

/// The kind of an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemType {
    /// 1.
    Login,
    /// 2.
    SecureNote,
    /// 3.
    Card,
    /// 4.
    Identity,
    /// 5.
    SshKey,
    /// 6.
    BankAccount,
    /// 7.
    DriversLicense,
    /// 8.
    Passport,
    /// A type this client does not know, or none.
    Unknown(i64),
}

impl ItemType {
    /// The type with wire number `number`.
    #[must_use]
    pub fn from_wire(number: i64) -> Self {
        match number {
            1 => Self::Login,
            2 => Self::SecureNote,
            3 => Self::Card,
            4 => Self::Identity,
            5 => Self::SshKey,
            6 => Self::BankAccount,
            7 => Self::DriversLicense,
            8 => Self::Passport,
            other => Self::Unknown(other),
        }
    }

    /// The wire number.
    #[must_use]
    pub fn wire_number(self) -> i64 {
        match self {
            Self::Login => 1,
            Self::SecureNote => 2,
            Self::Card => 3,
            Self::Identity => 4,
            Self::SshKey => 5,
            Self::BankAccount => 6,
            Self::DriversLicense => 7,
            Self::Passport => 8,
            Self::Unknown(number) => number,
        }
    }
}

/// The kind of a custom field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldKind {
    /// 0: shown text.
    Text,
    /// 1: hidden text.
    Hidden,
    /// 2: a checkbox, `"true"` or `"false"`.
    Boolean,
    /// 3: points at one of the item's own fields.
    Linked,
    /// A kind this client does not know.
    Unknown(i64),
}

impl FieldKind {
    /// The kind with wire number `number`.
    #[must_use]
    pub fn from_wire(number: i64) -> Self {
        match number {
            0 => Self::Text,
            1 => Self::Hidden,
            2 => Self::Boolean,
            3 => Self::Linked,
            other => Self::Unknown(other),
        }
    }
}

/// A custom field's name and kind; never its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSummary {
    /// The field name.
    pub name: String,
    /// The field kind.
    pub kind: FieldKind,
}

/// One secret of an item, named so a source can be asked for it alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretField {
    /// A login's password.
    Password,
    /// A login's TOTP secret (base32, `otpauth://` or `steam://`).
    Totp,
    /// The notes.
    Notes,
    /// A card's number.
    CardNumber,
    /// A card's security code.
    CardCode,
    /// An SSH key item's private key, as stored (OpenSSH PEM normally).
    SshPrivateKey,
    /// The value of custom field `index`, whatever its kind.
    CustomField(usize),
    /// An identity's social security number.
    Ssn,
    /// The passport number of an identity or a passport.
    PassportNumber,
    /// The licence number of an identity or a driver's licence.
    LicenseNumber,
    /// A bank account's number.
    AccountNumber,
    /// A bank account's PIN.
    Pin,
}

impl SecretField {
    /// Every secret but the custom fields, which [`SecretField::CustomField`] numbers.
    pub const ALL: [Self; 11] = [
        Self::Password,
        Self::Totp,
        Self::Notes,
        Self::CardNumber,
        Self::CardCode,
        Self::SshPrivateKey,
        Self::Ssn,
        Self::PassportNumber,
        Self::LicenseNumber,
        Self::AccountNumber,
        Self::Pin,
    ];

    /// A short name for messages.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::Password => "password".into(),
            Self::Totp => "TOTP secret".into(),
            Self::Notes => "notes".into(),
            Self::CardNumber => "card number".into(),
            Self::CardCode => "card code".into(),
            Self::SshPrivateKey => "SSH private key".into(),
            Self::CustomField(index) => format!("custom field {index}"),
            Self::Ssn => "social security number".into(),
            Self::PassportNumber => "passport number".into(),
            Self::LicenseNumber => "licence number".into(),
            Self::AccountNumber => "account number".into(),
            Self::Pin => "PIN".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_numbers_round_trip() {
        for number in 0..=10 {
            assert_eq!(ItemType::from_wire(number).wire_number(), number);
        }
        assert_eq!(ItemType::from_wire(5), ItemType::SshKey);
        assert_eq!(FieldKind::from_wire(1), FieldKind::Hidden);
        assert_eq!(FieldKind::from_wire(9), FieldKind::Unknown(9));
    }

    #[test]
    fn a_secret_is_named_without_its_value() {
        assert_eq!(SecretField::CustomField(2).label(), "custom field 2");
        assert_eq!(SecretField::SshPrivateKey.label(), "SSH private key");
    }
}
