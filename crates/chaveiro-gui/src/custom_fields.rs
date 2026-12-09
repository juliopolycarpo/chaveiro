// SPDX-License-Identifier: GPL-3.0-or-later

//! The custom fields of a form, the same in the login form and in the form of notes, cards
//! and identities.
//!
//! An edit lists the item's fields by name and kind, as `vault-items` carries them, and
//! never their values: a value is typed over "Unchanged", and a checkbox offers Unchanged,
//! On and Off. A field of the item keeps its name and kind. A new field takes a name, a
//! kind (Text, Hidden, or Checkbox from an agent that takes kinds) and a value. A linked
//! field, or one of a kind the window does not know, is listed only.
//!
//! What is typed is held in [`Zeroizing`] buffers and wiped when the form goes.

use std::fmt;

use chaveiro_proto::{SecretText, VaultCustomField, VaultFieldKind, VaultItem};
use zeroize::Zeroizing;

use crate::fields::fields_of;
use crate::login_editor::Secret;
use crate::policy_editor::ChoiceView;

/// What the user changes among the custom fields.
#[derive(Clone, PartialEq, Eq)]
pub enum CustomEdit {
    /// The name of the field at this index.
    Name(usize, String),
    /// The value of the field at this index.
    Value(usize, String),
    /// The kind of the new field at this index, by its place in
    /// [`CustomFieldView::kinds`].
    Kind(usize, usize),
    /// The state of the checkbox at this index, by its place in
    /// [`CustomFieldView::states`].
    Check(usize, usize),
    /// One more field.
    Add,
    /// Removes the field at this index.
    Remove(usize),
}

impl fmt::Debug for CustomEdit {
    /// Names the edit, never a value typed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(index, name) => write!(f, "Name({index}, {name:?})"),
            Self::Value(index, _) => write!(f, "Value({index}, <secret>)"),
            Self::Kind(index, choice) => write!(f, "Kind({index}, {choice})"),
            Self::Check(index, choice) => write!(f, "Check({index}, {choice})"),
            Self::Add => f.write_str("Add"),
            Self::Remove(index) => write!(f, "Remove({index})"),
        }
    }
}

impl CustomEdit {
    /// The edit of the window's `form-text(what, index, text)` for "custom-name" and
    /// "custom-value"; `None` for anything else or a negative index.
    #[must_use]
    pub fn typed(what: &str, index: i32, text: String) -> Option<Self> {
        let index = usize::try_from(index).ok()?;
        match what {
            "custom-name" => Some(Self::Name(index, text)),
            "custom-value" => Some(Self::Value(index, text)),
            _ => None,
        }
    }

    /// The edit of the window's `form-choose(what, index, choice)`: the kind of the new
    /// field at `index`, or the state of the checkbox there.
    #[must_use]
    pub fn chosen(what: &str, index: i32, choice: i32) -> Option<Self> {
        let index = usize::try_from(index).ok()?;
        let choice = usize::try_from(choice).ok()?;
        match what {
            "custom-kind" => Some(Self::Kind(index, choice)),
            "custom-check" => Some(Self::Check(index, choice)),
            _ => None,
        }
    }

    /// The edit of the window's `form-add("custom")` (`index` `None`) or
    /// `form-remove("custom", index)`.
    #[must_use]
    pub fn row(what: &str, index: Option<i32>) -> Option<Self> {
        if what != "custom" {
            return None;
        }
        match index {
            None => Some(Self::Add),
            Some(index) => usize::try_from(index).ok().map(Self::Remove),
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
    /// A field of the item, as the list names it.
    fn of_item(name: String, filled: bool, kind: DraftKind) -> Self {
        Self { name, existing: true, filled, kind, value: Secret::Unchanged, checked: None }
    }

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

/// One custom field as the window shows it.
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

impl fmt::Debug for CustomFieldView {
    /// Leaves out what was typed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomFieldView")
            .field("name", &self.name)
            .field("kind_label", &self.kind_label)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

/// The custom fields of one form. See the [module documentation](self).
#[derive(Clone, PartialEq, Eq, Default)]
pub(crate) struct CustomFields {
    drafts: Vec<CustomDraft>,
    /// Fields of the item the user removed, by name.
    removed: Vec<String>,
    /// The agent takes a kind for a written field: a new one may be a checkbox.
    kinds_taken: bool,
}

impl CustomFields {
    /// The fields of `item`, as the list names them. An agent that lists no kinds names
    /// only the filled fields, among the fields of the item's type.
    pub(crate) fn listed(item: &VaultItem) -> Self {
        let filled = |name: &str| {
            item.filled_fields.as_ref().is_none_or(|filled| filled.iter().any(|held| held == name))
        };
        let drafts = match &item.custom_fields {
            // Every field with its kind, filled or not.
            Some(listed) => listed
                .iter()
                .map(|field| {
                    CustomDraft::of_item(
                        field.name.clone(),
                        filled(&field.name),
                        DraftKind::listed(field.kind),
                    )
                })
                .collect(),
            // An older agent names only the filled ones, and not their kinds.
            None => {
                let named = fields_of(item.item_type);
                item.filled_fields
                    .iter()
                    .flatten()
                    .filter(|name| named.iter().all(|spec| spec.name != name.as_str()))
                    .map(|name| CustomDraft::of_item(name.clone(), true, DraftKind::Unlisted))
                    .collect()
            }
        };
        Self { drafts, ..Self::default() }
    }

    /// The same fields, offering a checkbox for a new field when the agent takes kinds.
    /// An older agent would write a checkbox as text.
    pub(crate) fn taking_kinds(self, taken: bool) -> Self {
        Self { kinds_taken: taken, ..self }
    }

    /// The kinds a new field may take with this agent.
    fn offered_kinds(&self) -> &'static [(DraftKind, &'static str)] {
        if self.kinds_taken { &NEW_FIELD_KINDS } else { &NEW_FIELD_KINDS[..2] }
    }

    /// Takes in what the user changed.
    pub(crate) fn apply(&mut self, edit: CustomEdit) {
        match edit {
            CustomEdit::Name(index, name) => {
                if let Some(field) = self.drafts.get_mut(index).filter(|field| !field.existing) {
                    field.name = name;
                }
            }
            CustomEdit::Value(index, text) => {
                let typed = self.drafts.get_mut(index).filter(|field| {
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
            CustomEdit::Kind(index, choice) => {
                let offered = self.offered_kinds();
                let field = self.drafts.get_mut(index).filter(|field| !field.existing);
                if let (Some(field), Some((kind, _))) = (field, offered.get(choice)) {
                    field.kind = *kind;
                    // A checkbox starts off; text typed before stays for a switch back.
                    field.checked = (*kind == DraftKind::Checkbox).then_some(false);
                }
            }
            CustomEdit::Check(index, choice) => {
                let field = self.drafts.get_mut(index).filter(|f| f.kind == DraftKind::Checkbox);
                if let Some(field) = field
                    && let Some((state, _)) = field.states().get(choice)
                {
                    field.checked = *state;
                }
            }
            CustomEdit::Add => self.drafts.push(CustomDraft {
                name: String::new(),
                existing: false,
                filled: false,
                kind: DraftKind::Text,
                value: Secret::Unchanged,
                checked: None,
            }),
            CustomEdit::Remove(index) => {
                // A linked field cannot be removed through the agent: it is listed only.
                let removable = self
                    .drafts
                    .get(index)
                    .is_some_and(|field| !matches!(field.kind, DraftKind::ReadOnly(_)));
                if removable {
                    let field = self.drafts.remove(index);
                    if field.existing {
                        self.removed.push(field.name);
                    }
                }
            }
        }
    }

    /// What is wrong with the fields, one line each.
    pub(crate) fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for (index, field) in self.drafts.iter().enumerate() {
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
                && self.drafts.iter().enumerate().any(|(other, field)| {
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

    /// The fields a save writes: new ones with a name, and existing ones given a new value.
    /// An existing field keeps its kind, so it is sent without one.
    pub(crate) fn written(&self) -> Vec<VaultCustomField> {
        self.drafts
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

    /// The fields of the item the user removed, by name.
    pub(crate) fn removed(&self) -> Vec<String> {
        self.removed.clone()
    }

    /// One field as the window shows it.
    fn view(&self, field: &CustomDraft, waiting: bool) -> CustomFieldView {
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

    /// The fields as the window shows them; nothing can be chosen while `waiting`.
    pub(crate) fn views(&self, waiting: bool) -> Vec<CustomFieldView> {
        self.drafts.iter().map(|field| self.view(field, waiting)).collect()
    }
}

#[cfg(test)]
mod tests;
