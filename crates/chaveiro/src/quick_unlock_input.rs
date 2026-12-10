// SPDX-License-Identifier: GPL-3.0-or-later

//! The question `chaveiro vault quick-unlock enable` asks at the terminal before it sends
//! anything: what turning quick unlock on gives up, then yes or no.
//!
//! The agent's dialog shows the same warning again and takes the master password; this
//! question only keeps a user who did not read the documentation from finding the
//! dialog without having been told.

use chaveiro_platform::terminal::{Echo, TerminalDevice, read_line};
use chaveiro_proto::VaultQuickUnlock;

/// The question after the warning.
pub const QUESTION: &str = "Turn quick unlock on? [y/N] ";

/// Shows the warning of `held` at `device`, then asks [`QUESTION`]. True only for `y` or
/// `yes`, in any case; anything else, and the end of input, is no.
///
/// # Errors
/// A message for a terminal that cannot be written or read.
pub fn confirm_quick_unlock(
    device: &mut impl TerminalDevice,
    held: &VaultQuickUnlock,
) -> Result<bool, String> {
    let failed = |error: std::io::Error| {
        format!("(terminal): expected to ask whether to turn quick unlock on | received: {error}")
    };
    device.write_text(&warning_text(held)).map_err(failed)?;
    let answer = read_line(device, QUESTION, Echo::Shown).map_err(failed)?;
    Ok(answer.is_some_and(|answer| {
        let answer = answer.trim();
        answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
    }))
}

/// The warning of `held`, one point per line, for the terminal.
#[must_use]
pub fn warning_text(held: &VaultQuickUnlock) -> String {
    let mut text = String::from("Quick unlock opens the vault with Windows Hello.\n");
    for line in &held.warning {
        text.push_str("  - ");
        text.push_str(line);
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io;

    use super::*;

    /// A terminal that types `typed` and keeps what it showed.
    #[derive(Default)]
    struct AnsweringTerminal {
        typed: VecDeque<u8>,
        shown: String,
    }

    impl AnsweringTerminal {
        fn typing(text: &str) -> Self {
            Self { typed: text.bytes().collect(), ..Self::default() }
        }
    }

    impl TerminalDevice for AnsweringTerminal {
        fn write_text(&mut self, text: &str) -> io::Result<()> {
            self.shown.push_str(text);
            Ok(())
        }

        fn hide_input(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn restore_input(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn read_input(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let Some(byte) = self.typed.pop_front() else { return Ok(0) };
            buffer[0] = byte;
            Ok(1)
        }
    }

    fn held() -> VaultQuickUnlock {
        VaultQuickUnlock {
            enabled: false,
            unusable: None,
            unavailable: None,
            expires_in_seconds: None,
            needs_password_first: false,
            max_age_seconds: 14 * 24 * 3600,
            warning: vec!["Your Windows PIN also unlocks the vault.".into(), "Second.".into()],
        }
    }

    #[test]
    fn only_yes_turns_it_on_after_the_warning_is_shown() {
        for (typed, expected) in [
            ("y\n", true),
            ("YES\n", true),
            (" yes \n", true),
            ("n\n", false),
            ("\n", false),
            ("", false),
            ("sure\n", false),
        ] {
            let mut terminal = AnsweringTerminal::typing(typed);
            assert_eq!(
                confirm_quick_unlock(&mut terminal, &held()),
                Ok(expected),
                "(answer {typed:?}): expected {expected}"
            );
            assert!(
                terminal
                    .shown
                    .contains("  - Your Windows PIN also unlocks the vault.\n  - Second.\n"),
                "(terminal): expected every warning line | received: {:?}",
                terminal.shown
            );
            assert!(terminal.shown.ends_with(QUESTION), "received: {:?}", terminal.shown);
        }
    }
}
