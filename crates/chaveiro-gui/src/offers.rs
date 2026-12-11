// SPDX-License-Identifier: GPL-3.0-or-later

//! What the vault's source offers, read in one place from its status.
//!
//! The daemon says what kind of source the vault is and what it supports
//! ([`VaultStatus::kind`], [`VaultStatus::supports`]). The model decides every button and
//! shortcut from [`VaultOffers`], so no screen tests the flags or the kind itself. A
//! capability the source lacks is not a passing block with a reason: its controls are not
//! shown, and its keys do nothing.

use chaveiro_proto::{VaultKind, VaultState, VaultStatus, VaultSupport};

/// What the vault's source offers. Without a vault, and for an agent older than the flags,
/// everything is offered: the checks that were already there still apply.
#[derive(Debug, Clone, Copy)]
pub struct VaultOffers {
    kind: VaultKind,
    supports: VaultSupport,
    state: Option<VaultState>,
}

impl VaultOffers {
    /// What `vault` offers.
    #[must_use]
    pub fn of(vault: Option<&VaultStatus>) -> Self {
        vault.map_or(
            Self { kind: VaultKind::Bitwarden, supports: VaultSupport::default(), state: None },
            |vault| Self { kind: vault.kind, supports: vault.supports, state: Some(vault.state) },
        )
    }

    /// There is an account to log in to.
    #[must_use]
    pub const fn login(self) -> bool {
        self.supports.login
    }

    /// A sync brings a newer copy.
    #[must_use]
    pub const fn sync(self) -> bool {
        self.supports.sync
    }

    /// Items and SSH keys can be created, edited, trashed and restored.
    #[must_use]
    pub const fn write(self) -> bool {
        self.supports.write
    }

    /// Quick unlock can be turned on.
    #[must_use]
    pub const fn quick_unlock(self) -> bool {
        self.supports.quick_unlock
    }

    /// The source cannot be opened and nobody can log in to fix that: a database file that
    /// is missing or unreadable. A source with a login is "logged out" instead.
    #[must_use]
    pub const fn unavailable(self) -> bool {
        matches!(self.state, Some(VaultState::LoggedOut)) && !self.login()
    }

    /// The secret that opens the vault, as a sentence names it.
    #[must_use]
    pub const fn secret_name(self) -> &'static str {
        match self.kind {
            VaultKind::Bitwarden | VaultKind::Other => "master password",
            VaultKind::Keepass => "database password",
        }
    }

    /// The vault in a few words for a heading: "The vault", or "The database".
    #[must_use]
    pub const fn noun(self) -> &'static str {
        match self.kind {
            VaultKind::Keepass => "database",
            VaultKind::Bitwarden | VaultKind::Other => "vault",
        }
    }

    /// The source, short, for the line under the footer's vault state; empty for the account
    /// whose server the window always spoke of.
    #[must_use]
    pub fn footer_detail(self, vault: &VaultStatus) -> String {
        match self.kind {
            VaultKind::Bitwarden => String::new(),
            VaultKind::Keepass => match &vault.account {
                Some(file) => format!("KeePass · {file}"),
                None => "KeePass database".to_owned(),
            },
            VaultKind::Other => String::new(),
        }
    }
}

/// The source in full, for the heading of a screen that stands in for the vault: the
/// account at its server as before, or the kind of source and where it is.
#[must_use]
pub fn source_line(vault: &VaultStatus) -> String {
    match vault.kind {
        VaultKind::Keepass => format!("KeePass database {}", vault.server),
        VaultKind::Bitwarden | VaultKind::Other => match &vault.account {
            Some(account) => format!("{account} · {}", vault.server),
            None => vault.server.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(kind: VaultKind, supports: VaultSupport, state: VaultState) -> VaultStatus {
        VaultStatus {
            server: if kind == VaultKind::Keepass { "~/work.kdbx" } else { "https://v.example" }
                .into(),
            kind,
            supports,
            state,
            account: (state != VaultState::LoggedOut).then(|| {
                if kind == VaultKind::Keepass { "work.kdbx" } else { "ana@example.com" }.into()
            }),
            login_required: false,
            reason: None,
            ssh_keys: 0,
            synced_seconds_ago: None,
            sync_problem: None,
            configured_email: None,
            cli_gate: None,
            clipboard_clear_seconds: None,
            login_method: None,
            warnings: Vec::new(),
        }
    }

    const READ_ONLY: VaultSupport =
        VaultSupport { login: false, sync: false, write: false, quick_unlock: false };

    #[test]
    fn no_vault_and_an_account_offer_everything_and_are_not_unavailable() {
        let account = status(VaultKind::Bitwarden, VaultSupport::default(), VaultState::LoggedOut);
        for offers in [VaultOffers::of(None), VaultOffers::of(Some(&account))] {
            assert!(
                offers.login() && offers.sync() && offers.write() && offers.quick_unlock(),
                "(offers of an account): expected all four | received: {offers:?}"
            );
            assert!(!offers.unavailable(), "(account logged out): expected it not unavailable");
        }
    }

    #[test]
    fn a_database_offers_nothing_of_an_account_and_is_unavailable_only_when_logged_out() {
        let locked = status(VaultKind::Keepass, READ_ONLY, VaultState::Locked);
        let offers = VaultOffers::of(Some(&locked));
        assert!(
            !offers.login() && !offers.sync() && !offers.write() && !offers.quick_unlock(),
            "(offers of a database): expected none | received: {offers:?}"
        );
        assert!(!offers.unavailable(), "(locked database): expected it available");
        assert_eq!(offers.secret_name(), "database password");
        assert_eq!(offers.noun(), "database");

        let missing = status(VaultKind::Keepass, READ_ONLY, VaultState::LoggedOut);
        assert!(VaultOffers::of(Some(&missing)).unavailable());
    }

    #[test]
    fn a_database_that_seals_its_key_offers_quick_unlock_alone() {
        let sealing = VaultSupport { quick_unlock: true, ..READ_ONLY };
        let vault = status(VaultKind::Keepass, sealing, VaultState::Unlocked);
        let offers = VaultOffers::of(Some(&vault));
        assert!(offers.quick_unlock() && !offers.write() && !offers.login());
    }

    #[test]
    fn the_source_is_named_by_its_kind_and_the_account_keeps_its_server() {
        let database = status(VaultKind::Keepass, READ_ONLY, VaultState::Locked);
        assert_eq!(source_line(&database), "KeePass database ~/work.kdbx");
        assert_eq!(
            VaultOffers::of(Some(&database)).footer_detail(&database),
            "KeePass · work.kdbx"
        );

        let account = status(VaultKind::Bitwarden, VaultSupport::default(), VaultState::Locked);
        assert_eq!(source_line(&account), "ana@example.com · https://v.example");
        assert_eq!(VaultOffers::of(Some(&account)).footer_detail(&account), "");

        let logged_out =
            status(VaultKind::Bitwarden, VaultSupport::default(), VaultState::LoggedOut);
        assert_eq!(source_line(&logged_out), "https://v.example");
    }
}
