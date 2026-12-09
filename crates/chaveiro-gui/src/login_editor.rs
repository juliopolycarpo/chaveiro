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
    PasswordRules, SecretText, VaultCustomField, VaultFieldKind, VaultItem, VaultItemType,
    VaultLogin, VaultLoginChanges,
};
use zeroize::Zeroizing;

use crate::policy_editor::ChoiceView;
use crate::view::Tone;
use crate::worker::ItemWrite;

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
    /// The kind of the new custom field at this index, by its place in
    /// [`CustomFieldView::kinds`].
    CustomKind(usize, usize),
    /// The state of the checkbox at this index, by its place in
    /// [`CustomFieldView::states`].
    CustomCheck(usize, usize),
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
            "generator" => Self::Generator(on),
            "generator-class" => Self::GeneratorClass(index?, on),
            _ => return None,
        })
    }

    /// The edit of the window's `form-choose(what, index, choice)`: the kind of the new
    /// custom field at `index`, or the state of the checkbox there.
    #[must_use]
    pub fn chosen(what: &str, index: i32, choice: i32) -> Option<Self> {
        let index = usize::try_from(index).ok()?;
        let choice = usize::try_from(choice).ok()?;
        match what {
            "custom-kind" => Some(Self::CustomKind(index, choice)),
            "custom-check" => Some(Self::CustomCheck(index, choice)),
            _ => None,
        }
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
        LoginEdit::CustomKind(..) => "CustomKind",
        LoginEdit::CustomCheck(..) => "CustomCheck",
        LoginEdit::AddCustom => "AddCustom",
        LoginEdit::RemoveCustom(_) => "RemoveCustom",
        LoginEdit::Generator(_) => "Generator",
        LoginEdit::GeneratorLength(_) => "GeneratorLength",
        LoginEdit::GeneratorClass(..) => "GeneratorClass",
        LoginEdit::Regenerate => "Regenerate",
    }
}

/// A secret as the form holds it; the other item forms hold every value the list does not
/// carry this way too.
#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) enum Secret {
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
    pub(crate) fn shown(&self) -> Zeroizing<String> {
        match self {
            Self::Typed(text) => text.clone(),
            Self::Unchanged | Self::Cleared => Zeroizing::new(String::new()),
        }
    }

    /// The value a new login gets.
    pub(crate) fn created(&self) -> Option<SecretText> {
        match self {
            Self::Typed(text) if !text.is_empty() => {
                Some(SecretText::new(text.as_str().to_owned()))
            }
            _ => None,
        }
    }

    /// The value an edit sends: none to keep, an empty one to clear.
    pub(crate) fn changed(&self) -> Option<SecretText> {
        match self {
            Self::Unchanged => None,
            Self::Typed(text) => Some(SecretText::new(text.as_str().to_owned())),
            Self::Cleared => Some(SecretText::new(String::new())),
        }
    }
}

/// The kind of a custom field, as the form knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DraftKind {
    Text,
    Hidden,
    Checkbox,
    /// A field of the item the agent did not say the kind of: an agent older than the
    /// kinds. Its value is typed as text, and the agent keeps its kind.
    Unlisted,
    /// Linked to another field, or of a kind this window does not know: listed only.
    ReadOnly(VaultFieldKind),
}

impl DraftKind {
    const fn listed(kind: VaultFieldKind) -> Self {
        match kind {
            VaultFieldKind::Text => Self::Text,
            VaultFieldKind::Hidden => Self::Hidden,
            VaultFieldKind::Boolean => Self::Checkbox,
            other => Self::ReadOnly(other),
        }
    }

    /// The word the form shows beside a field of the item.
    const fn label(self) -> &'static str {
        match self {
            Self::Text => "Text",
            Self::Hidden => "Hidden",
            Self::Checkbox => "Checkbox",
            Self::Unlisted => "",
            Self::ReadOnly(VaultFieldKind::Linked) => "Linked",
            Self::ReadOnly(_) => "Unknown kind",
        }
    }
}

/// The kinds a new custom field may take, in the order the form offers them; the last
/// only from an agent that takes a kind ([`chaveiro_proto::capability::FIELD_KIND`]).
const NEW_FIELD_KINDS: [(DraftKind, &str); 3] =
    [(DraftKind::Text, "Text"), (DraftKind::Hidden, "Hidden"), (DraftKind::Checkbox, "Checkbox")];

/// One custom field of the form.
#[derive(Clone, PartialEq, Eq)]
struct CustomDraft {
    name: String,
    /// The item has it: its name and kind stay, and only a typed value changes it.
    existing: bool,
    /// The item's field holds a value, as the list says.
    filled: bool,
    kind: DraftKind,
    /// What was typed, for a field of text.
    value: Secret,
    /// The checkbox's state: `None` keeps the item's, which the list does not carry.
    checked: Option<bool>,
}

impl CustomDraft {
    /// The states a checkbox offers: a field of the item may stay as it is.
    fn states(&self) -> &'static [(Option<bool>, &'static str)] {
        if self.existing {
            &[(None, "Unchanged"), (Some(true), "On"), (Some(false), "Off")]
        } else {
            &[(Some(false), "Off"), (Some(true), "On")]
        }
    }

    /// Whether a save writes the field: a new one always, an existing one once changed.
    fn changed(&self) -> bool {
        !self.existing
            || match self.kind {
                DraftKind::Checkbox => self.checked.is_some(),
                DraftKind::ReadOnly(_) => false,
                _ => !matches!(self.value, Secret::Unchanged),
            }
    }

    /// The value a save writes.
    fn written_value(&self) -> SecretText {
        match self.kind {
            DraftKind::Checkbox => SecretText::new(self.checked.unwrap_or(false).to_string()),
            _ => self.value.changed().unwrap_or_else(|| SecretText::new(String::new())),
        }
    }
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

/// Where a form stands: this one, and the form of the other item types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Phase {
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
    /// Its value is typed blind, as a password.
    pub hidden: bool,
    /// The kind of a field of the item, in a word; empty for a new field and from an agent
    /// that does not say.
    pub kind_label: String,
    /// The kinds a new field may take; none for a field of the item.
    pub kinds: Vec<ChoiceView>,
    /// A checkbox: [`Self::states`] stand for the value input.
    pub checkbox: bool,
    /// The states of a checkbox.
    pub states: Vec<ChoiceView>,
    /// Listed only: the value cannot be typed here.
    pub read_only: bool,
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
    /// The agent takes a kind for a written field: a new one may be a checkbox.
    kinds_taken: bool,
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
            kinds_taken: false,
            generator: None,
            phase: Phase::Editing,
        }
    }

    /// The same form, offering a checkbox for a new field when `taken`: the agent takes
    /// a kind for a written field. An older agent would write a checkbox as text.
    #[must_use]
    pub fn taking_kinds(self, taken: bool) -> Self {
        Self { kinds_taken: taken, ..self }
    }

    /// The form of an edit of `item`, filled with what the list says of it, or `None` for
    /// an item that is not a login.
    #[must_use]
    pub fn edit(item: &VaultItem) -> Option<Self> {
        if item.item_type != VaultItemType::Login {
            return None;
        }
        let username = item.subtitle.clone().unwrap_or_default();
        let filled = |name: &str| {
            item.filled_fields.as_ref().is_none_or(|filled| filled.iter().any(|held| held == name))
        };
        let custom = match &item.custom_fields {
            // Every field with its kind, filled or not.
            Some(listed) => listed
                .iter()
                .map(|field| CustomDraft {
                    name: field.name.clone(),
                    existing: true,
                    filled: filled(&field.name),
                    kind: DraftKind::listed(field.kind),
                    value: Secret::Unchanged,
                    checked: None,
                })
                .collect(),
            // An older agent names only the filled ones, and not their kinds.
            None => item
                .filled_fields
                .iter()
                .flatten()
                .filter(|name| !STANDARD_FIELDS.contains(&name.as_str()))
                .map(|name| CustomDraft {
                    name: name.clone(),
                    existing: true,
                    filled: true,
                    kind: DraftKind::Unlisted,
                    value: Secret::Unchanged,
                    checked: None,
                })
                .collect(),
        };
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
                let typed = self.custom.get_mut(index).filter(|field| {
                    !matches!(field.kind, DraftKind::Checkbox | DraftKind::ReadOnly(_))
                });
                if let Some(field) = typed {
                    field.value = if text.is_empty() && field.existing {
                        Secret::Unchanged
                    } else {
                        Secret::Typed(Zeroizing::new(text))
                    };
                }
            }
            LoginEdit::CustomKind(index, choice) => {
                let offered = self.offered_kinds();
                let field = self.custom.get_mut(index).filter(|field| !field.existing);
                if let (Some(field), Some((kind, _))) = (field, offered.get(choice)) {
                    field.kind = *kind;
                    // A checkbox starts off; text typed before stays for a switch back.
                    field.checked = (*kind == DraftKind::Checkbox).then_some(false);
                }
            }
            LoginEdit::CustomCheck(index, choice) => {
                let field = self.custom.get_mut(index).filter(|f| f.kind == DraftKind::Checkbox);
                if let Some(field) = field
                    && let Some((state, _)) = field.states().get(choice)
                {
                    field.checked = *state;
                }
            }
            LoginEdit::AddCustom => self.custom.push(CustomDraft {
                name: String::new(),
                existing: false,
                filled: false,
                kind: DraftKind::Text,
                value: Secret::Unchanged,
                checked: None,
            }),
            LoginEdit::RemoveCustom(index) => {
                // A linked field cannot be removed through the agent: it is listed only.
                let removable = self
                    .custom
                    .get(index)
                    .is_some_and(|field| !matches!(field.kind, DraftKind::ReadOnly(_)));
                if removable {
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
            // Only a new field must have a name of its own: an item may already hold two
            // fields of one name, which the form keeps and the edit leaves alone.
            } else if !field.existing
                && !name.is_empty()
                && self.custom.iter().enumerate().any(|(other, field)| {
                    field.name.trim() == name && (field.existing || other < index)
                })
            {
                problems.push(format!(
                    "(custom field {}): expected a name of its own | received: {name:?}, already used",
                    index + 1
                ));
            }
        }
        problems
    }

    /// The kinds a new field may take with this agent.
    fn offered_kinds(&self) -> &'static [(DraftKind, &'static str)] {
        if self.kinds_taken { &NEW_FIELD_KINDS } else { &NEW_FIELD_KINDS[..2] }
    }

    /// The custom fields a save writes: new ones with a name, and existing ones given a
    /// new value. An existing field keeps its kind, so it is sent without one.
    fn written_fields(&self) -> Vec<VaultCustomField> {
        self.custom
            .iter()
            .filter(|field| !field.name.trim().is_empty() && field.changed())
            .map(|field| {
                let name = field.name.trim().to_owned();
                let value = field.written_value();
                if field.existing {
                    return VaultCustomField { name, value, hidden: None, kind: None };
                }
                let kind = match field.kind {
                    DraftKind::Hidden => VaultFieldKind::Hidden,
                    DraftKind::Checkbox => VaultFieldKind::Boolean,
                    _ => VaultFieldKind::Text,
                };
                if self.kinds_taken {
                    VaultCustomField::of_kind(name, value, kind)
                } else {
                    // An older agent reads only `hidden`.
                    let hidden = Some(kind == VaultFieldKind::Hidden);
                    VaultCustomField { name, value, hidden, kind: None }
                }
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
            field_order: None,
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
    fn write(&self) -> Option<ItemWrite> {
        if self.name.trim().is_empty() || !self.problems().is_empty() {
            return None;
        }
        match &self.original {
            None => Some(ItemWrite::Create(Box::new(self.created()))),
            Some(original) => {
                let changes = self.changes(original);
                (!changes.touched().is_empty()).then(|| ItemWrite::Edit {
                    item_id: original.item_id.clone(),
                    changes: Box::new(changes),
                })
            }
        }
    }

    /// Starts a save as write number `write`: what to send, or `None` when Save has nothing
    /// to do.
    pub fn save(&mut self, write: u64) -> Option<ItemWrite> {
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

    /// One custom field as the window shows it.
    fn custom_view(&self, field: &CustomDraft, waiting: bool) -> CustomFieldView {
        let choice = |label: &str, selected: bool| ChoiceView {
            label: label.to_owned(),
            explanation: String::new(),
            selected,
            enabled: !waiting,
        };
        let checkbox = field.kind == DraftKind::Checkbox;
        CustomFieldView {
            name: field.name.clone(),
            value: field.value.shown(),
            placeholder: match field.kind {
                // Short enough for the row at the window's narrowest, as the secrets'.
                DraftKind::ReadOnly(VaultFieldKind::Linked) => "Linked field".to_owned(),
                DraftKind::ReadOnly(_) => "Web vault only".to_owned(),
                _ if !field.existing => "Value".to_owned(),
                _ if field.filled => "Unchanged".to_owned(),
                _ => "Not set".to_owned(),
            },
            existing: field.existing,
            hidden: field.kind == DraftKind::Hidden,
            kind_label: if field.existing { field.kind.label().to_owned() } else { String::new() },
            kinds: if field.existing {
                Vec::new()
            } else {
                self.offered_kinds()
                    .iter()
                    .map(|(kind, label)| choice(label, *kind == field.kind))
                    .collect()
            },
            checkbox,
            states: if checkbox {
                field
                    .states()
                    .iter()
                    .map(|(state, label)| choice(label, *state == field.checked))
                    .collect()
            } else {
                Vec::new()
            },
            read_only: matches!(field.kind, DraftKind::ReadOnly(_)),
        }
    }

    /// The form as the window shows it.
    #[must_use]
    pub fn view(&self) -> LoginEditorView {
        let problems = self.problems();
        let write = self.write();
        let summary = match (&write, &self.original) {
            (Some(ItemWrite::Edit { changes, .. }), _) => {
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
            custom: self.custom.iter().map(|field| self.custom_view(field, waiting)).collect(),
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

/// The touched fields of an edit in words: `name, password and PIN`. The names are those
/// of the changes' `touched`, for a login or any other type.
pub(crate) fn changes_words(touched: &[String]) -> String {
    let words: Vec<String> = touched
        .iter()
        .map(|name| match name.as_str() {
            "username" => "user name".to_owned(),
            "uri" => "websites".to_owned(),
            "totp" => "one-time code".to_owned(),
            "notes" => "notes".to_owned(),
            "cardholder_name" => "cardholder".to_owned(),
            "number" => "card number".to_owned(),
            "exp_month" => "expiry month".to_owned(),
            "exp_year" => "expiry year".to_owned(),
            "code" => "security code".to_owned(),
            "ssn" => "social security number".to_owned(),
            "address1" => "address line 1".to_owned(),
            "address2" => "address line 2".to_owned(),
            "address3" => "address line 3".to_owned(),
            // first_name, passport_number and the like read as words with spaces.
            other => other.replace('_', " "),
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
