// SPDX-License-Identifier: GPL-3.0-or-later

//! What the window shows, as plain data: [`crate::model::AppModel::view`] builds it, the
//! executable copies it into the Slint window, and tests read it.

use std::fmt;

use chaveiro_proto::VaultItemType;
use zeroize::Zeroize;

use crate::fields::FieldLook;
use crate::model::{Section, VaultAction};

/// How a line should be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tone {
    /// Ordinary.
    #[default]
    Neutral,
    /// All is well.
    Good,
    /// Worth a look.
    Caution,
    /// Something failed.
    Danger,
}

/// Whether the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionView {
    /// No answer yet.
    Connecting,
    /// It answers.
    Up,
    /// It does not.
    Down {
        /// One line.
        title: String,
        /// What to do about it.
        detail: String,
    },
}

/// One line of the status footer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FooterLine {
    /// How to read it.
    pub tone: Tone,
    /// The words; empty hides the line.
    pub text: String,
}

/// The status footer of the sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FooterView {
    /// Whether the agent runs.
    pub agent: FooterLine,
    /// How the vault is.
    pub vault: FooterLine,
    /// What the daemon reports as not working: subject and message.
    pub problems: Vec<(String, String)>,
}

/// Which vault screen is up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultScreen {
    /// No answer from the daemon yet.
    Connecting,
    /// The daemon does not answer.
    AgentDown,
    /// The daemon has no vault.
    NoVault,
    /// No account on the device.
    LoggedOut,
    /// Locked.
    Locked,
    /// Unlocked, the items on their way.
    Loading,
    /// Unlocked, the items listed.
    Unlocked,
}

/// One field of the selected item.
///
/// A shown secret is in `value`, so `Debug` leaves it out and the buffer is wiped when the
/// view goes.
#[derive(Clone, PartialEq, Eq)]
pub struct FieldView {
    /// The name `vault-get` takes.
    pub name: String,
    /// The label.
    pub label: String,
    /// What the row shows: the value, or a mask.
    pub value: String,
    /// How the value is laid out.
    pub look: FieldLook,
    /// Whether the value is a secret.
    pub secret: bool,
    /// Whether `value` is the value and not a mask.
    pub shown: bool,
    /// Whether the row offers to show the value: it comes from the daemon.
    pub can_reveal: bool,
    /// Whether the row offers to copy the value: there is one.
    pub can_copy: bool,
    /// Whether a request for it is on its way.
    pub waiting: bool,
    /// A line under the value: what went wrong, or what is awaited.
    pub note: String,
    /// How to read the note.
    pub note_tone: Tone,
    /// For a shown code, the whole seconds it stays valid.
    pub countdown: Option<u32>,
    /// The keyboard shortcut that copies it, or empty.
    pub shortcut: String,
}

impl fmt::Debug for FieldView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if self.secret && self.shown { "<secret>" } else { self.value.as_str() };
        f.debug_struct("FieldView")
            .field("name", &self.name)
            .field("value", &value)
            .field("shown", &self.shown)
            .field("waiting", &self.waiting)
            .field("note", &self.note)
            .field("countdown", &self.countdown)
            .finish_non_exhaustive()
    }
}

impl Drop for FieldView {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// The selected item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailView {
    /// Its name.
    pub name: String,
    /// Its kind, for the icon.
    pub kind: VaultItemType,
    /// Its kind in words.
    pub kind_words: String,
    /// Its line in the list.
    pub subtitle: String,
    /// Its fields.
    pub fields: Vec<FieldView>,
}

/// The vault section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultView {
    /// Which screen.
    pub screen: VaultScreen,
    /// The headline of a screen without items.
    pub heading: String,
    /// The line under it.
    pub explanation: String,
    /// The account, when the device holds one.
    pub account: String,
    /// The server.
    pub server: String,
    /// Whether the login screen asks for the email.
    pub ask_email: bool,
    /// The vault action in flight.
    pub busy: Option<VaultAction>,
    /// What the user waits for meanwhile.
    pub busy_text: String,
    /// The outcome of the last action, while it matters.
    pub notice: Option<(Tone, String)>,
    /// "synced 5m ago".
    pub sync_words: String,
    /// How many items the vault has.
    pub item_count: usize,
    /// How many match the search.
    pub visible_count: usize,
    /// The selected row.
    pub selected_position: Option<usize>,
    /// The line shown where the list is empty.
    pub empty_text: String,
    /// The choices of the folder filter, "All items" first; empty when the vault has no
    /// folders and the filter is not shown.
    pub folder_choices: Vec<String>,
    /// The chosen one, as an index of `folder_choices`.
    pub folder_choice: usize,
    /// The selected item.
    pub detail: Option<DetailView>,
}

/// One SSH key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyView {
    /// Its name.
    pub name: String,
    /// Algorithm and source.
    pub origin: String,
    /// `SHA256:...`.
    pub fingerprint: String,
    /// Whether it is unlocked.
    pub unlocked: bool,
    /// Its unlock waits for the daemon's dialog.
    pub unlocking: bool,
    /// It is locked, and the daemon would keep it unlocked for a while: the card offers
    /// to unlock it.
    pub can_unlock: bool,
    /// Its state in words.
    pub state: String,
    /// Its policy in words.
    pub policy: String,
    /// Where requests may come from.
    pub origins: String,
}

/// The SSH keys section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeysView {
    /// The keys.
    pub rows: Vec<KeyView>,
    /// The outcome of the last lock, while it matters.
    pub notice: Option<(Tone, String)>,
    /// Whether any key is unlocked: "Lock all" has something to do.
    pub any_unlocked: bool,
    /// Some key's unlock waits for the daemon's dialog: no second one starts.
    pub any_unlocking: bool,
    /// Some key offers an unlock, so the keyboard hint names `Space`.
    pub any_can_unlock: bool,
}

/// Everything the window shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// The section on screen.
    pub section: Section,
    /// Whether the daemon answers.
    pub connection: ConnectionView,
    /// The status footer.
    pub footer: FooterView,
    /// The vault section.
    pub vault: VaultView,
    /// The SSH keys section.
    pub keys: KeysView,
    /// The quiet line at the bottom: the clipboard countdown or a passing message.
    pub toast: (Tone, String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn password_row(shown: bool) -> FieldView {
        FieldView {
            name: "password".into(),
            label: "Password".into(),
            value: if shown {
                "correct-horse".into()
            } else {
                "••••••••••".into()
            },
            look: FieldLook::Code,
            secret: true,
            shown,
            can_reveal: true,
            can_copy: true,
            waiting: false,
            note: String::new(),
            note_tone: Tone::Neutral,
            countdown: None,
            shortcut: "Ctrl+P".into(),
        }
    }

    #[test]
    fn a_shown_secret_stays_out_of_debug_output() {
        let printed = format!("{:?}", password_row(true));
        assert!(
            !printed.contains("correct-horse"),
            "(debug of a shown password): expected no value | received: {printed}"
        );
        assert!(
            printed.contains("<secret>"),
            "(debug of a shown password): expected a placeholder | received: {printed}"
        );
        let masked = format!("{:?}", password_row(false));
        assert!(
            masked.contains("••••••••••"),
            "(debug of a masked row): expected the mask | received: {masked}"
        );
    }
}
