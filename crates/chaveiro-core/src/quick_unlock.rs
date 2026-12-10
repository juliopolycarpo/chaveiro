// SPDX-License-Identifier: GPL-3.0-or-later

//! Words and names quick unlock shares between the daemon, the dialog, the command line and
//! the window, so each says the same thing.
//!
//! Quick unlock opens the vault with Windows Hello (a face, a fingerprint or the Windows
//! PIN) instead of the master password, for a limited time after the password was last
//! typed. The vault side is in `chaveiro-vault`'s `account` module.

use std::time::Duration;

/// How the system credentials of quick unlock are named, before the account's id.
pub const CREDENTIAL_PREFIX: &str = "chaveiro-quick-unlock-";

/// What the command line and the window say on a system without quick unlock.
pub const NOT_SUPPORTED: &str = "not supported on this system yet";

/// The name of the system credential of the account whose id is `account_id`.
#[must_use]
pub fn credential_name(account_id: &str) -> String {
    format!("{CREDENTIAL_PREFIX}{account_id}")
}

/// `max_age` in words: `14 days`, `1 day`, `12 hours`, `90 minutes`. Rounded down to the
/// largest unit that fits at least once.
#[must_use]
pub fn age_in_words(max_age: Duration) -> String {
    let seconds = max_age.as_secs();
    let (amount, unit) = match seconds {
        86_400.. => (seconds / 86_400, "day"),
        3600.. => (seconds / 3600, "hour"),
        _ => (seconds / 60, "minute"),
    };
    let plural = if amount == 1 { "" } else { "s" };
    format!("{amount} {unit}{plural}")
}

/// The warning shown before quick unlock is turned on, by the command line, the window and
/// the dialog: what the user trades for not typing the password. Kept short: the dialog
/// must fit a small laptop screen with it.
///
/// `after_restart` is `quick_unlock_after_restart`: when it is off, the warning adds that
/// the master password comes first after a restart.
#[must_use]
pub fn warning(max_age: Duration, after_restart: bool) -> [String; 3] {
    let restart = if after_restart { "" } else { ", and a restart needs the password first" };
    [
        "Your Windows PIN also unlocks the vault.".to_owned(),
        "Any program you run can ask Windows Hello for the key; a face needs no click. \
         Approve only right after chaveiro asks."
            .to_owned(),
        format!(
            "It turns off after {} and at logout until turned on again{restart}.",
            age_in_words(max_age)
        ),
    ]
}

/// The line an unlock dialog shows when quick unlock just turned off because the master
/// password was last typed more than `max_age` ago.
#[must_use]
pub fn expired_notice(max_age: Duration) -> String {
    format!(
        "Quick unlock turned off after {}. Turn it on again once unlocked.",
        age_in_words(max_age)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_credential_name_starts_with_the_prefix() {
        assert_eq!(credential_name("1f2e3d4c5b6a7980"), "chaveiro-quick-unlock-1f2e3d4c5b6a7980");
    }

    #[test]
    fn ages_read_in_the_largest_whole_unit() {
        let cases = [
            (14 * 86_400, "14 days"),
            (86_400, "1 day"),
            (36 * 3600, "1 day"),
            (12 * 3600, "12 hours"),
            (3600, "1 hour"),
            (90 * 60, "1 hour"),
            (59 * 60, "59 minutes"),
            (60, "1 minute"),
        ];
        for (seconds, words) in cases {
            assert_eq!(
                age_in_words(Duration::from_secs(seconds)),
                words,
                "(age of {seconds} s): expected {words:?}"
            );
        }
    }

    #[test]
    fn the_warning_says_the_three_things_the_user_trades() {
        let [pin, programs, password] = warning(Duration::from_secs(14 * 86_400), true);
        assert!(pin.contains("Windows PIN also unlocks the vault"), "received: {pin}");
        assert!(
            programs.contains("Any program you run")
                && programs.contains("right after chaveiro asks")
                && programs.contains("a face needs no click"),
            "received: {programs}"
        );
        assert!(
            password.contains("turns off after 14 days")
                && password.contains("at logout")
                && password.contains("until turned on again")
                && !password.contains("restart"),
            "received: {password}"
        );
        let [_, _, password] = warning(Duration::from_secs(14 * 86_400), false);
        assert!(
            password.ends_with("turned on again, and a restart needs the password first."),
            "(quick_unlock_after_restart off): expected the restart sentence | received: {password}"
        );
    }

    #[test]
    fn the_expired_notice_names_the_age_and_what_to_do() {
        assert_eq!(
            expired_notice(Duration::from_secs(14 * 86_400)),
            "Quick unlock turned off after 14 days. Turn it on again once unlocked."
        );
    }
}
