// SPDX-License-Identifier: GPL-3.0-or-later

//! The form of one login: a new one, or the changes to one the vault holds.
//!
//! The window never writes the vault. Save sends the login, or only what changed, to the
//! agent, which asks the user in its own dialog and writes it. An edit starts from what the
//! item list carries (name, user name, websites, favorite, the names of the filled fields)
//! and never from a secret: fetching the password only to show it in the form would cost
//! an approval of its own. A secret input of an edit is empty and reads "Unchanged"; typing
//! replaces the value, and Remove empties it.
//!
//! Secrets typed or generated here are held in [`Zeroizing`] buffers and wiped when the form
//! goes.

use std::fmt;

use chaveiro_proto::{
    PasswordRules, SecretText, VaultCustomField, VaultItem, VaultItemType, VaultLogin,
    VaultLoginChanges,
};
use zeroize::Zeroizing;

use crate::policy_editor::ChoiceView;
use crate::view::Tone;
use crate::worker::LoginWrite;

/// The fields of a login `vault-items` names by these names; any other filled field is a
/// custom one.
pub const STANDARD_FIELDS: [&str; 5] = ["username", "uri", "password", "totp", "notes"];

/// The shortest password the generator panel offers; the agent's generator needs one
/// character per chosen class, four at most.
pub const SHORTEST_GENERATED: u32 = 4;

/// The longest, the generator's own limit.
pub const LONGEST_GENERATED: u32 = 128;

/// The secrets of a login, which the form never shows unless typed or generated here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSlot {
    /// The password.
    Password,
    /// The TOTP secret.
    Totp,
    /// The notes, which the agent guards as a secret.
    Notes,
}

impl SecretSlot {
    /// The name `vault-items` lists it by.
    const fn field(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Notes => "notes",
        }
    }
}

/// The classes of the generator, in the order its panel shows them.
pub const GENERATOR_CLASSES: [&str; 5] = ["a–z", "A–Z", "0–9", "!@#$%^&*", "Avoid look-alikes"];

/// What the user changes in the form.
#[derive(Clone, PartialEq, Eq)]
pub enum LoginEdit {
    /// The item's name.
    Name(String),
    /// The user name.
    Username(String),
    /// The website at this index.
    Uri(usize, String),
    /// One more website.
    AddUri,
    /// Removes the website at this index.
    RemoveUri(usize),
    /// Favorite or not.
    Favorite(bool),
    /// What is typed in a secret's input; empty is "unchanged" for an edit.
    Secret(SecretSlot, String),
    /// Empties a secret the item holds.
    ClearSecret(SecretSlot),
    /// Shows or hides the password.
    ShowPassword(bool),
    /// The name of the custom field at this index.
    CustomName(usize, String),
    /// The value of the custom field at this index.
    CustomValue(usize, String),
    /// Whether the new custom field at this index is hidden.
    CustomHidden(usize, bool),
    /// One more custom field.
    AddCustom,
    /// Removes the custom field at this index.
    RemoveCustom(usize),
    /// Opens or closes the generator panel.
    Generator(bool),
    /// The generated length.
    GeneratorLength(u32),
    /// A class of [`GENERATOR_CLASSES`], on or off.
    GeneratorClass(usize, bool),
    /// Generates again with the same rules.
    Regenerate,
}

impl fmt::Debug for LoginEdit {
    /// Names the edit, never what was typed into a secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secret(slot, _) => write!(f, "Secret({slot:?}, <secret>)"),
            Self::CustomValue(index, _) => write!(f, "CustomValue({index}, <secret>)"),
            Self::Name(name) => write!(f, "Name({name:?})"),
            other => write!(f, "{}", edit_name(other)),
        }
    }
}

impl SecretSlot {
    /// The slot the window names `name`: "password", "totp" or "notes".
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        SLOTS.into_iter().find(|slot| slot.field() == name)
    }
}

impl LoginEdit {
    /// The edit of the window's `form-text(what, index, text)`; `None` for a name it does
    /// not know or a negative index.
    #[must_use]
    pub fn typed(what: &str, index: i32, text: String) -> Option<Self> {
        let index = usize::try_from(index).ok();
        Some(match what {
            "name" => Self::Name(text),
            "username" => Self::Username(text),
            "uri" => Self::Uri(index?, text),
            "custom-name" => Self::CustomName(index?, text),
            "custom-value" => Self::CustomValue(index?, text),
            other => Self::Secret(SecretSlot::named(other)?, text),
        })
    }

    /// The edit of the window's `form-toggle(what, index, on)`.
    #[must_use]
    pub fn toggled(what: &str, index: i32, on: bool) -> Option<Self> {
        let index = usize::try_from(index).ok();
        Some(match what {
            "favorite" => Self::Favorite(on),
            "show-password" => Self::ShowPassword(on),
            "custom-hidden" => Self::CustomHidden(index?, on),
            "generator" => Self::Generator(on),
            "generator-class" => Self::GeneratorClass(index?, on),
            _ => return None,
        })
    }

    /// The edit of the window's `form-add(what)` or `form-remove(what, index)`: a row
    /// more when `index` is `None`, the row at `index` less otherwise.
    #[must_use]
    pub fn row(what: &str, index: Option<i32>) -> Option<Self> {
        let removed = match index {
            Some(index) => Some(usize::try_from(index).ok()?),
            None => None,
        };
        Some(match (what, removed) {
            ("uri", None) => Self::AddUri,
            ("uri", Some(index)) => Self::RemoveUri(index),
            ("custom", None) => Self::AddCustom,
            ("custom", Some(index)) => Self::RemoveCustom(index),
            _ => return None,
        })
    }
}

const fn edit_name(edit: &LoginEdit) -> &'static str {
    match edit {
        LoginEdit::Name(_) => "Name",
        LoginEdit::Username(_) => "Username",
        LoginEdit::Uri(..) => "Uri",
        LoginEdit::AddUri => "AddUri",
        LoginEdit::RemoveUri(_) => "RemoveUri",
        LoginEdit::Favorite(_) => "Favorite",
        LoginEdit::Secret(..) => "Secret",
        LoginEdit::ClearSecret(_) => "ClearSecret",
        LoginEdit::ShowPassword(_) => "ShowPassword",
        LoginEdit::CustomName(..) => "CustomName",
        LoginEdit::CustomValue(..) => "CustomValue",
        LoginEdit::CustomHidden(..) => "CustomHidden",
        LoginEdit::AddCustom => "AddCustom",
        LoginEdit::RemoveCustom(_) => "RemoveCustom",
        LoginEdit::Generator(_) => "Generator",
        LoginEdit::GeneratorLength(_) => "GeneratorLength",
        LoginEdit::GeneratorClass(..) => "GeneratorClass",
        LoginEdit::Regenerate => "Regenerate",
    }
}

/// A secret as the form holds it.
#[derive(Clone, PartialEq, Eq, Default)]
enum Secret {
    /// Nothing typed: an edit keeps the item's value, a new login has none.
    #[default]
    Unchanged,
    /// Typed or generated.
    Typed(Zeroizing<String>),
    /// The item's value is to go.
    Cleared,
}

impl Secret {
    /// What the input shows: only what was typed here.
    fn shown(&self) -> Zeroizing<String> {
        match self {
            Self::Typed(text) => text.clone(),
            Self::Unchanged | Self::Cleared => Zeroizing::new(String::new()),
        }
    }

    /// The value a new login gets.
    fn created(&self) -> Option<SecretText> {
        match self {
            Self::Typed(text) if !text.is_empty() => {
                Some(SecretText::new(text.as_str().to_owned()))
            }
            _ => None,
        }
    }

    /// The value an edit sends: none to keep, an empty one to clear.
    fn changed(&self) -> Option<SecretText> {
        match self {
            Self::Unchanged => None,
            Self::Typed(text) => Some(SecretText::new(text.as_str().to_owned())),
            Self::Cleared => Some(SecretText::new(String::new())),
        }
    }
}

/// One custom field of the form.
#[derive(Clone, PartialEq, Eq)]
struct CustomDraft {
    name: String,
    /// The item has it: its name and kind stay, and only a typed value changes it.
    existing: bool,
    /// A new field is hidden text rather than shown text.
    hidden: bool,
    value: Secret,
}

/// What the form started from, for an edit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Original {
    item_id: String,
    name: String,
    username: String,
    uris: Vec<String>,
    favorite: bool,
    /// The fields that hold a value, as `vault-items` names them; `None` from an agent
    /// that does not say.
    filled: Option<Vec<String>>,
}

/// Where the form stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// The user is editing.
    Editing,
    /// Saved; the agent's dialog is up, and the form waits as long as it does.
    Waiting { write: u64 },
    /// The last Save did not save, for this reason, or was withdrawn; the draft is kept.
    Outcome { tone: Tone, text: String },
}

/// The generator panel.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Generator {
    rules: PasswordRules,
    /// The request whose answer the panel waits for.
    asked: Option<u64>,
    /// Why the last generation failed.
    problem: Option<String>,
}

/// One custom field as the form shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct CustomFieldView {
    /// Its name.
    pub name: String,
    /// What was typed for it here; never the item's value.
    pub value: Zeroizing<String>,
    /// What the empty input says.
    pub placeholder: String,
    /// The item has it: the name cannot change here.
    pub existing: bool,
    /// Hidden text, for a new field.
    pub hidden: bool,
}

/// The form as the window shows it. Secrets are in [`Zeroizing`] buffers, and `Debug`
/// leaves them out.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginEditorView {
    /// "New login", or the name of the edited item.
    pub title: String,
    /// It edits an item of the vault, rather than creating one.
    pub editing: bool,
    /// The name typed.
    pub name: String,
    /// The user name typed.
    pub username: String,
    /// The websites, one input each; at least one.
    pub uris: Vec<String>,
    /// Favorite.
    pub favorite: bool,
    /// What was typed or generated for each [`SecretSlot`], in its order.
    pub secrets: [Zeroizing<String>; 3],
    /// What each empty secret input says.
    pub secret_placeholders: [String; 3],
    /// Whether each secret offers Remove: an edit of an item that holds it.
    pub can_clear: [bool; 3],
    /// The password shows in clear.
    pub password_shown: bool,
    /// The custom fields.
    pub custom: Vec<CustomFieldView>,
    /// The generator panel is open.
    pub generator_open: bool,
    /// Its length.
    pub generator_length: u32,
    /// Its classes, as [`GENERATOR_CLASSES`].
    pub generator_classes: Vec<ChoiceView>,
    /// A password is on its way.
    pub generating: bool,
    /// Why the generator has nothing to give; empty when it has.
    pub generator_problem: String,
    /// What is wrong with the draft, one problem per line; empty when nothing is.
    pub problems: String,
    /// What Save would do, in words.
    pub summary: String,
    /// Save does something and is allowed.
    pub can_save: bool,
    /// The agent's dialog is up.
    pub waiting: bool,
    /// How the last Save ended, when it did not save.
    pub outcome: Option<(Tone, String)>,
}

impl fmt::Debug for LoginEditorView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginEditorView")
            .field("title", &self.title)
            .field("name", &self.name)
            .field("can_save", &self.can_save)
            .field("waiting", &self.waiting)
            .field("problems", &self.problems)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

/// The form of one login. See the [module documentation](self).
#[derive(Clone, PartialEq, Eq)]
pub struct LoginEditor {
    original: Option<Original>,
    name: String,
    /// The name was typed in: an empty one is then a problem worth showing.
    name_touched: bool,
    username: String,
    uris: Vec<String>,
    favorite: bool,
    secrets: [Secret; 3],
    password_shown: bool,
    custom: Vec<CustomDraft>,
    /// Custom fields of the item the user removed.
    removed_custom: Vec<String>,
    generator: Option<Generator>,
    phase: Phase,
}

impl fmt::Debug for LoginEditor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginEditor")
            .field("item", &self.original.as_ref().map(|original| &original.item_id))
            .field("name", &self.name)
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}

/// The secrets in the order of [`LoginEditorView::secrets`].
const SLOTS: [SecretSlot; 3] = [SecretSlot::Password, SecretSlot::Totp, SecretSlot::Notes];

impl LoginEditor {
    /// The draft of `slot`.
    const fn secret(&self, slot: SecretSlot) -> &Secret {
        let [password, totp, notes] = &self.secrets;
        match slot {
            SecretSlot::Password => password,
            SecretSlot::Totp => totp,
            SecretSlot::Notes => notes,
        }
    }

    const fn secret_mut(&mut self, slot: SecretSlot) -> &mut Secret {
        let [password, totp, notes] = &mut self.secrets;
        match slot {
            SecretSlot::Password => password,
            SecretSlot::Totp => totp,
            SecretSlot::Notes => notes,
        }
    }
}

impl LoginEditor {
    /// An empty form for a new login.
    #[must_use]
    pub fn new_login() -> Self {
        Self {
            original: None,
            name: String::new(),
            name_touched: false,
            username: String::new(),
            uris: vec![String::new()],
            favorite: false,
            secrets: Default::default(),
            password_shown: false,
            custom: Vec::new(),
            removed_custom: Vec::new(),
            generator: None,
            phase: Phase::Editing,
        }
    }

    /// The form of an edit of `item`, filled with what the list says of it, or `None` for
    /// an item that is not a login.
    #[must_use]
    pub fn edit(item: &VaultItem) -> Option<Self> {
        if item.item_type != VaultItemType::Login {
            return None;
        }
        let username = item.subtitle.clone().unwrap_or_default();
        let custom = item
            .filled_fields
            .iter()
            .flatten()
            .filter(|name| !STANDARD_FIELDS.contains(&name.as_str()))
            .map(|name| CustomDraft {
                name: name.clone(),
                existing: true,
                hidden: false,
                value: Secret::Unchanged,
            })
            .collect();
        let mut uris = item.uris.clone();
        if uris.is_empty() {
            uris.push(String::new());
        }
        Some(Self {
            original: Some(Original {
                item_id: item.id.clone(),
                name: item.name.clone(),
                username: username.clone(),
                uris: item.uris.clone(),
                favorite: item.favorite,
                filled: item.filled_fields.clone(),
            }),
            name: item.name.clone(),
            name_touched: true,
            username,
            uris,
            favorite: item.favorite,
            custom,
            ..Self::new_login()
        })
    }

    /// The id of the edited item; `None` for a new login.
    #[must_use]
    pub fn item_id(&self) -> Option<&str> {
        self.original.as_ref().map(|original| original.item_id.as_str())
    }

    /// The write whose dialog the form waits for.
    #[must_use]
    pub const fn waiting_write(&self) -> Option<u64> {
        match self.phase {
            Phase::Waiting { write } => Some(write),
            _ => None,
        }
    }

    /// Takes in what the user changed. Nothing changes while the dialog is up. Returns the
    /// rules to generate a password with, when the change asks for one.
    pub fn apply(&mut self, edit: LoginEdit) -> Option<PasswordRules> {
        if self.waiting_write().is_some() {
            return None;
        }
        if matches!(self.phase, Phase::Outcome { .. }) {
            self.phase = Phase::Editing;
        }
        match edit {
            LoginEdit::Name(name) => {
                self.name = name;
                self.name_touched = true;
            }
            LoginEdit::Username(username) => self.username = username,
            LoginEdit::Uri(index, text) => {
                if let Some(uri) = self.uris.get_mut(index) {
                    *uri = text;
                }
            }
            LoginEdit::AddUri => self.uris.push(String::new()),
            LoginEdit::RemoveUri(index) => {
                if index < self.uris.len() {
                    self.uris.remove(index);
                }
                // The form always offers one input.
                if self.uris.is_empty() {
                    self.uris.push(String::new());
                }
            }
            LoginEdit::Favorite(on) => self.favorite = on,
            LoginEdit::Secret(slot, text) => {
                *self.secret_mut(slot) = if text.is_empty() && self.original.is_some() {
                    Secret::Unchanged
                } else {
                    Secret::Typed(Zeroizing::new(text))
                };
            }
            LoginEdit::ClearSecret(slot) => {
                if self.holds(slot.field()) {
                    *self.secret_mut(slot) = Secret::Cleared;
                }
            }
            LoginEdit::ShowPassword(on) => self.password_shown = on,
            LoginEdit::CustomName(index, name) => {
                if let Some(field) = self.custom.get_mut(index).filter(|field| !field.existing) {
                    field.name = name;
                }
            }
            LoginEdit::CustomValue(index, text) => {
                if let Some(field) = self.custom.get_mut(index) {
                    field.value = if text.is_empty() && field.existing {
                        Secret::Unchanged
                    } else {
                        Secret::Typed(Zeroizing::new(text))
                    };
                }
            }
            LoginEdit::CustomHidden(index, hidden) => {
                if let Some(field) = self.custom.get_mut(index).filter(|field| !field.existing) {
                    field.hidden = hidden;
                }
            }
            LoginEdit::AddCustom => self.custom.push(CustomDraft {
                name: String::new(),
                existing: false,
                hidden: false,
                value: Secret::Unchanged,
            }),
            LoginEdit::RemoveCustom(index) => {
                if index < self.custom.len() {
                    let field = self.custom.remove(index);
                    if field.existing {
                        self.removed_custom.push(field.name);
                    }
                }
            }
            LoginEdit::Generator(open) => {
                if !open {
                    self.generator = None;
                    return None;
                }
                let generator = self.generator.get_or_insert(Generator {
                    rules: PasswordRules::default(),
                    asked: None,
                    problem: None,
                });
                return rules_to_generate(generator);
            }
            LoginEdit::GeneratorLength(length) => {
                let generator = self.generator.as_mut()?;
                generator.rules.length = length.clamp(SHORTEST_GENERATED, LONGEST_GENERATED);
                return rules_to_generate(generator);
            }
            LoginEdit::GeneratorClass(index, on) => {
                let generator = self.generator.as_mut()?;
                let rules = &mut generator.rules;
                match index {
                    0 => rules.lowercase = on,
                    1 => rules.uppercase = on,
                    2 => rules.digits = on,
                    3 => rules.symbols = on,
                    4 => rules.avoid_ambiguous = on,
                    _ => return None,
                }
                return rules_to_generate(generator);
            }
            LoginEdit::Regenerate => return self.generator.as_mut().and_then(rules_to_generate),
        }
        None
    }

    /// The generator's request `asked` is on its way.
    pub fn generating(&mut self, asked: u64) {
        if let Some(generator) = &mut self.generator {
            generator.asked = Some(asked);
            generator.problem = None;
        }
    }

    /// The answer to the generator's request `asked`: it becomes the password, unless a
    /// later request is on its way or the panel closed.
    pub fn generated(&mut self, asked: u64, password: &SecretText) {
        let Some(generator) = self.generator.as_mut().filter(|g| g.asked == Some(asked)) else {
            return;
        };
        generator.asked = None;
        if self.waiting_write().is_none() {
            *self.secret_mut(SecretSlot::Password) =
                Secret::Typed(Zeroizing::new(password.expose().to_owned()));
        }
    }

    /// The generator's request `asked` failed, for `reason`.
    pub fn generation_failed(&mut self, asked: u64, reason: String) {
        if let Some(generator) = self.generator.as_mut().filter(|g| g.asked == Some(asked)) {
            generator.asked = None;
            generator.problem = Some(reason);
        }
    }

    /// Whether the item holds `field`, as the list says. A list that names no fields says
    /// nothing, and every field may hold a value.
    fn holds(&self, field: &str) -> bool {
        self.original.as_ref().is_some_and(|original| {
            original.filled.as_ref().is_none_or(|filled| filled.iter().any(|held| held == field))
        })
    }

    /// The websites as saved: trimmed, empty ones left out.
    fn cleaned_uris(&self) -> Vec<String> {
        self.uris.iter().map(|uri| uri.trim().to_owned()).filter(|uri| !uri.is_empty()).collect()
    }

    /// What is wrong with the draft, one line each.
    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.name_touched && self.name.trim().is_empty() {
            problems
                .push("(name): expected a name for the login | received: an empty one".to_owned());
        }
        for (index, field) in self.custom.iter().enumerate() {
            let name = field.name.trim();
            if name.is_empty() && !matches!(field.value, Secret::Unchanged) {
                problems.push(format!(
                    "(custom field {}): expected a name | received: an empty one",
                    index + 1
                ));
            } else if !name.is_empty()
                && self.custom.iter().take(index).any(|earlier| earlier.name.trim() == name)
            {
                problems.push(format!(
                    "(custom field {}): expected a name of its own | received: {name:?}, already used",
                    index + 1
                ));
            }
        }
        problems
    }

    /// The custom fields a save writes: new ones with a name, and existing ones given a
    /// new value. An existing field keeps its kind.
    fn written_fields(&self) -> Vec<VaultCustomField> {
        self.custom
            .iter()
            .filter(|field| !field.name.trim().is_empty())
            .filter_map(|field| {
                let value = match (&field.value, field.existing) {
                    (Secret::Unchanged, true) => return None,
                    (value, _) => value.changed().unwrap_or_else(|| SecretText::new(String::new())),
                };
                Some(VaultCustomField {
                    name: field.name.trim().to_owned(),
                    value,
                    hidden: (!field.existing).then_some(field.hidden),
                    kind: None,
                })
            })
            .collect()
    }

    /// What an edit changes, compared with what the form started from.
    fn changes(&self, original: &Original) -> VaultLoginChanges {
        let name = self.name.trim();
        let uris = self.cleaned_uris();
        let [password, totp, notes] = &self.secrets;
        VaultLoginChanges {
            name: (name != original.name).then(|| name.to_owned()),
            username: (self.username.trim() != original.username)
                .then(|| self.username.trim().to_owned()),
            password: password.changed(),
            totp: totp.changed(),
            notes: notes.changed(),
            uris: (uris != original.uris).then_some(uris),
            fields: self.written_fields(),
            remove_fields: self.removed_custom.clone(),
            favorite: (self.favorite != original.favorite).then_some(self.favorite),
        }
    }

    /// The new login a save creates.
    fn created(&self) -> VaultLogin {
        let [password, totp, notes] = &self.secrets;
        VaultLogin {
            name: self.name.trim().to_owned(),
            username: Some(self.username.trim().to_owned()).filter(|name| !name.is_empty()),
            password: password.created(),
            totp: totp.created(),
            uris: self.cleaned_uris(),
            notes: notes.created(),
            fields: self.written_fields(),
            favorite: self.favorite,
        }
    }

    /// What Save would write, or `None` when it would write nothing or the draft has a
    /// problem.
    fn write(&self) -> Option<LoginWrite> {
        if self.name.trim().is_empty() || !self.problems().is_empty() {
            return None;
        }
        match &self.original {
            None => Some(LoginWrite::Create(Box::new(self.created()))),
            Some(original) => {
                let changes = self.changes(original);
                (!changes.touched().is_empty()).then(|| LoginWrite::Edit {
                    item_id: original.item_id.clone(),
                    changes: Box::new(changes),
                })
            }
        }
    }

    /// Starts a save as write number `write`: what to send, or `None` when Save has nothing
    /// to do.
    pub fn save(&mut self, write: u64) -> Option<LoginWrite> {
        if self.waiting_write().is_some() {
            return None;
        }
        let what = self.write()?;
        self.phase = Phase::Waiting { write };
        Some(what)
    }

    /// The agent did not save the draft: `text` says why, in `tone`.
    pub fn failed(&mut self, tone: Tone, text: String) {
        self.phase = Phase::Outcome { tone, text };
    }

    /// The form as the window shows it.
    #[must_use]
    pub fn view(&self) -> LoginEditorView {
        let problems = self.problems();
        let write = self.write();
        let summary = match (&write, &self.original) {
            (Some(LoginWrite::Edit { changes, .. }), _) => {
                format!("Save changes to: {}.", changes_words(&changes.touched()))
            }
            (Some(_), _) => "Save adds this login to the vault.".to_owned(),
            (None, Some(_)) => "Nothing changed yet.".to_owned(),
            (None, None) => "Give the login a name to save it.".to_owned(),
        };
        let placeholder = |slot: SecretSlot| -> String {
            match (self.secret(slot), &self.original) {
                // Short enough for the password row at the window's narrowest; the form
                // says once, under its title, that typing replaces an unchanged secret.
                (Secret::Cleared, _) => "Removed on save".to_owned(),
                (_, Some(_)) if self.holds(slot.field()) => "Unchanged".to_owned(),
                (_, Some(_)) => "Not set".to_owned(),
                (_, None) => match slot {
                    SecretSlot::Password => "Type or generate".to_owned(),
                    SecretSlot::Totp => "Base32 secret or otpauth:// URI".to_owned(),
                    SecretSlot::Notes => "Optional".to_owned(),
                },
            }
        };
        let generator = self.generator.as_ref();
        let rules = generator.map(|generator| generator.rules).unwrap_or_default();
        let classes =
            [rules.lowercase, rules.uppercase, rules.digits, rules.symbols, rules.avoid_ambiguous];
        let waiting = self.waiting_write().is_some();
        LoginEditorView {
            title: match &self.original {
                Some(original) => format!("Edit {}", original.name),
                None => "New login".to_owned(),
            },
            editing: self.original.is_some(),
            name: self.name.clone(),
            username: self.username.clone(),
            uris: self.uris.clone(),
            favorite: self.favorite,
            secrets: SLOTS.map(|slot| self.secret(slot).shown()),
            secret_placeholders: SLOTS.map(placeholder),
            can_clear: SLOTS
                .map(|slot| self.holds(slot.field()) && *self.secret(slot) != Secret::Cleared),
            password_shown: self.password_shown,
            custom: self
                .custom
                .iter()
                .map(|field| CustomFieldView {
                    name: field.name.clone(),
                    value: field.value.shown(),
                    placeholder: if field.existing {
                        "Unchanged".to_owned()
                    } else {
                        "Value".to_owned()
                    },
                    existing: field.existing,
                    hidden: field.hidden,
                })
                .collect(),
            generator_open: generator.is_some(),
            generator_length: rules.length,
            generator_classes: GENERATOR_CLASSES
                .iter()
                .zip(classes)
                .map(|(label, selected)| ChoiceView {
                    label: (*label).to_owned(),
                    explanation: String::new(),
                    selected,
                    enabled: !waiting,
                })
                .collect(),
            generating: generator.is_some_and(|generator| generator.asked.is_some()),
            generator_problem: generator
                .and_then(|generator| {
                    generator.problem.clone().or_else(|| rules_problem(&generator.rules))
                })
                .unwrap_or_default(),
            problems: problems.join("\n"),
            summary,
            can_save: write.is_some() && !waiting,
            waiting,
            outcome: match &self.phase {
                Phase::Outcome { tone, text } => Some((*tone, text.clone())),
                _ => None,
            },
        }
    }
}

/// Why `rules` give no password, as the agent's generator would say it; `None` when they
/// give one.
fn rules_problem(rules: &PasswordRules) -> Option<String> {
    let classes = [rules.lowercase, rules.uppercase, rules.digits, rules.symbols];
    (!classes.contains(&true)).then(|| {
        "(password rules): expected at least one of a–z, A–Z, 0–9, symbols | received: none"
            .to_owned()
    })
}

/// The rules to ask the agent for, or `None` when they give no password.
fn rules_to_generate(generator: &mut Generator) -> Option<PasswordRules> {
    generator.problem = None;
    if rules_problem(&generator.rules).is_some() {
        generator.asked = None;
        return None;
    }
    Some(generator.rules)
}

/// The touched fields of an edit in words: `name, password and PIN`.
fn changes_words(touched: &[String]) -> String {
    let words: Vec<String> = touched
        .iter()
        .map(|name| match name.as_str() {
            "username" => "user name".to_owned(),
            "uri" => "websites".to_owned(),
            "totp" => "one-time code".to_owned(),
            other => other.to_owned(),
        })
        .collect();
    match words.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod tests;
