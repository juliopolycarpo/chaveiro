// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn github() -> VaultItem {
    VaultItem {
        id: "0b9c1a6e".into(),
        name: "GitHub".into(),
        item_type: VaultItemType::Login,
        subtitle: Some("ana".into()),
        uris: vec!["https://github.com".into()],
        favorite: true,
        folder: None,
        filled_fields: Some(["username", "password", "uri", "PIN"].map(str::to_owned).to_vec()),
        custom_fields: None,
        edit_refusal: None,
        trash_refusal: None,
    }
}

fn edited() -> LoginEditor {
    LoginEditor::edit(&github()).expect("(GitHub): expected a form for a login")
}

fn changes_of(editor: &mut LoginEditor) -> VaultLoginChanges {
    match editor.save(1) {
        Some(LoginWrite::Edit { changes, .. }) => *changes,
        other => panic!("(save): expected an edit | received: {other:?}"),
    }
}

#[test]
fn a_new_login_saves_what_was_typed_and_drops_empty_values() {
    let mut editor = LoginEditor::new_login();
    assert!(!editor.view().can_save, "(empty form): expected Save off");
    assert!(editor.view().problems.is_empty(), "(empty form): expected no problem shown yet");
    for edit in [
        LoginEdit::Name("  Forgejo ".into()),
        LoginEdit::Username("ana".into()),
        LoginEdit::Uri(0, "https://code.example".into()),
        LoginEdit::AddUri,
        LoginEdit::Secret(SecretSlot::Password, "pw".into()),
        LoginEdit::AddCustom,
        LoginEdit::CustomName(0, "PIN".into()),
        LoginEdit::CustomValue(0, "4321".into()),
        LoginEdit::CustomHidden(0, true),
        LoginEdit::Favorite(true),
    ] {
        editor.apply(edit);
    }
    let view = editor.view();
    assert!(view.can_save, "(filled form): expected Save on | received: {view:?}");
    let Some(LoginWrite::Create(login)) = editor.save(4) else {
        panic!("(save): expected a new login");
    };
    assert_eq!(login.name, "Forgejo");
    assert_eq!(login.uris, ["https://code.example"], "(websites): expected the empty one dropped");
    assert_eq!(login.password.as_ref().map(SecretText::expose), Some("pw"));
    assert_eq!(login.totp, None);
    assert_eq!(login.fields.len(), 1);
    assert_eq!(login.fields[0].hidden, Some(true));
    assert!(login.favorite);
    assert_eq!(editor.waiting_write(), Some(4));
    assert!(editor.view().waiting && !editor.view().can_save);
}

#[test]
fn an_edit_starts_from_the_list_and_never_from_a_secret() {
    let view = edited().view();
    assert_eq!(
        (view.name.as_str(), view.username.as_str(), view.uris.as_slice(), view.favorite),
        ("GitHub", "ana", ["https://github.com".to_owned()].as_slice(), true)
    );
    assert!(view.secrets.iter().all(|secret| secret.is_empty()), "(secrets): expected none filled");
    assert_eq!(view.secret_placeholders[0], "Unchanged");
    assert_eq!(view.secret_placeholders[1], "Not set", "(totp): the item holds none");
    assert_eq!(view.can_clear, [true, false, false]);
    assert_eq!(view.custom.len(), 1, "(custom fields): expected PIN from the filled fields");
    assert!(view.custom[0].existing);
    assert!(!view.can_save, "(untouched edit): expected Save off");
    assert_eq!(view.summary, "Nothing changed yet.");
}

#[test]
fn an_edit_sends_only_what_changed() {
    let mut editor = edited();
    editor.apply(LoginEdit::Name("GitHub personal".into()));
    editor.apply(LoginEdit::Secret(SecretSlot::Password, "new".into()));
    editor.apply(LoginEdit::CustomValue(0, "9999".into()));
    assert_eq!(editor.view().summary, "Save changes to: name, password and PIN.");
    let changes = changes_of(&mut editor);
    assert_eq!(changes.name.as_deref(), Some("GitHub personal"));
    assert_eq!(changes.password.as_ref().map(SecretText::expose), Some("new"));
    assert_eq!((changes.username, changes.uris, changes.favorite), (None, None, None));
    assert_eq!(changes.fields.len(), 1);
    assert_eq!(changes.fields[0].hidden, None, "(existing field): expected its kind kept");
}

#[test]
fn typing_then_erasing_a_secret_keeps_it_and_remove_clears_it() {
    let mut editor = edited();
    editor.apply(LoginEdit::Secret(SecretSlot::Password, "x".into()));
    editor.apply(LoginEdit::Secret(SecretSlot::Password, String::new()));
    assert!(!editor.view().can_save, "(erased input): expected the password unchanged");
    editor.apply(LoginEdit::ClearSecret(SecretSlot::Password));
    assert_eq!(editor.view().secret_placeholders[0], "Removed on save");
    let changes = changes_of(&mut editor);
    assert_eq!(changes.password.as_ref().map(SecretText::expose), Some(""));
    // A secret the item does not hold has nothing to remove.
    let mut editor = edited();
    editor.apply(LoginEdit::ClearSecret(SecretSlot::Totp));
    assert!(!editor.view().can_save);
}

#[test]
fn removing_websites_and_custom_fields_is_a_change() {
    let mut editor = edited();
    editor.apply(LoginEdit::RemoveUri(0));
    editor.apply(LoginEdit::RemoveCustom(0));
    assert_eq!(editor.view().uris, [String::new()], "(websites): expected one empty input left");
    let changes = changes_of(&mut editor);
    assert_eq!(changes.uris, Some(Vec::new()));
    assert_eq!(changes.remove_fields, ["PIN"]);
}

#[test]
fn problems_name_the_field_and_block_save() {
    let mut editor = edited();
    editor.apply(LoginEdit::Name("  ".into()));
    assert!(editor.view().problems.contains("(name): expected a name"), "{:?}", editor.view());
    assert!(editor.save(1).is_none());

    let mut editor = LoginEditor::new_login();
    editor.apply(LoginEdit::Name("Mail".into()));
    editor.apply(LoginEdit::AddCustom);
    editor.apply(LoginEdit::CustomValue(0, "v".into()));
    editor.apply(LoginEdit::AddCustom);
    editor.apply(LoginEdit::CustomName(1, "PIN".into()));
    editor.apply(LoginEdit::AddCustom);
    editor.apply(LoginEdit::CustomName(2, "PIN".into()));
    let problems = editor.view().problems;
    assert!(problems.contains("(custom field 1): expected a name"), "{problems}");
    assert!(problems.contains("(custom field 3): expected a name of its own"), "{problems}");
    assert!(!editor.view().can_save);
}

#[test]
fn the_generator_asks_for_its_rules_and_only_the_latest_answer_counts() {
    let mut editor = LoginEditor::new_login();
    let rules = editor.apply(LoginEdit::Generator(true));
    assert_eq!(rules, Some(PasswordRules::default()), "(open): expected a password asked for");
    editor.generating(1);
    let rules = editor.apply(LoginEdit::GeneratorLength(32));
    assert_eq!(rules.map(|rules| rules.length), Some(32));
    editor.generating(2);
    assert!(editor.view().generating);
    editor.generated(1, &SecretText::new("stale".into()));
    assert!(editor.view().secrets[0].is_empty(), "(stale answer): expected it dropped");
    editor.generated(2, &SecretText::new("fresh".into()));
    assert_eq!(editor.view().secrets[0].as_str(), "fresh");
    assert!(!editor.view().generating);

    // Lengths are kept to what the generator takes; no class at all asks for nothing.
    assert_eq!(editor.apply(LoginEdit::GeneratorLength(1)).map(|r| r.length), Some(4));
    for class in 0..4 {
        editor.apply(LoginEdit::GeneratorClass(class, false));
    }
    assert!(editor.apply(LoginEdit::Regenerate).is_none());
    assert!(editor.view().generator_problem.contains("expected at least one of"));
    editor.generation_failed(9, "ignored".into());
    editor.apply(LoginEdit::GeneratorClass(2, true));
    editor.generating(3);
    editor.generation_failed(3, "(password length): expected 1 to 128".into());
    assert_eq!(editor.view().generator_problem, "(password length): expected 1 to 128");
}

#[test]
fn nothing_changes_while_the_dialog_is_up_and_an_outcome_clears_on_the_next_edit() {
    let mut editor = edited();
    editor.apply(LoginEdit::Favorite(false));
    assert!(editor.save(5).is_some());
    editor.apply(LoginEdit::Name("other".into()));
    assert_eq!(editor.view().name, "GitHub", "(waiting): expected edits ignored");
    assert!(editor.save(6).is_none(), "(waiting): expected no second save");
    editor.failed(Tone::Neutral, "Not saved: denied in the dialog.".into());
    let view = editor.view();
    assert_eq!(view.outcome, Some((Tone::Neutral, "Not saved: denied in the dialog.".into())));
    assert!(view.can_save, "(denied): expected the draft kept for another try");
    editor.apply(LoginEdit::Name("GitHub 2".into()));
    assert_eq!(editor.view().outcome, None);
}

#[test]
fn only_logins_open_a_form_and_debug_never_prints_a_secret() {
    let note = VaultItem { item_type: VaultItemType::SecureNote, ..github() };
    assert!(LoginEditor::edit(&note).is_none());
    let mut editor = LoginEditor::new_login();
    editor.apply(LoginEdit::Secret(SecretSlot::Password, "hunter2-secret".into()));
    let printed = format!(
        "{editor:?} {:?} {:?}",
        editor.view(),
        LoginEdit::Secret(SecretSlot::Password, "hunter2-secret".into())
    );
    assert!(!printed.contains("hunter2"), "(debug): expected no secret | received: {printed}");
}

#[test]
fn changed_fields_read_as_a_list() {
    assert_eq!(changes_words(&["uri".to_owned()]), "websites");
    assert_eq!(
        changes_words(&["username".to_owned(), "totp".to_owned(), "notes".to_owned()]),
        "user name, one-time code and notes"
    );
}

/// The longest placeholder, in characters, that fits each input at the window's minimum
/// width of 800 px, measured on the screenshots: the password and a custom value share
/// their row with buttons, the one-time code and notes have the pane's width.
const NARROW_PASSWORD_ROW: usize = 16;
const NARROW_WIDE_ROW: usize = 31;

#[test]
fn every_placeholder_fits_its_input_at_the_narrowest_window() {
    let mut new = LoginEditor::new_login();
    new.apply(LoginEdit::AddCustom);
    let mut cleared = edited();
    cleared.apply(LoginEdit::ClearSecret(SecretSlot::Password));
    for (case, view) in
        [("new", new.view()), ("edit", edited().view()), ("cleared", cleared.view())]
    {
        let [password, totp, notes] = &view.secret_placeholders;
        let narrow =
            std::iter::once(password).chain(view.custom.iter().map(|field| &field.placeholder));
        for text in narrow {
            assert!(
                text.chars().count() <= NARROW_PASSWORD_ROW,
                "({case} form, password or custom value): expected at most {NARROW_PASSWORD_ROW} characters | received: {text:?}"
            );
        }
        for text in [totp, notes] {
            assert!(
                text.chars().count() <= NARROW_WIDE_ROW,
                "({case} form, one-time code or notes): expected at most {NARROW_WIDE_ROW} characters | received: {text:?}"
            );
        }
    }
}

#[test]
fn the_windows_callback_names_read_as_edits() {
    assert_eq!(LoginEdit::typed("name", -1, "A".into()), Some(LoginEdit::Name("A".into())));
    assert_eq!(LoginEdit::typed("uri", 2, "x".into()), Some(LoginEdit::Uri(2, "x".into())));
    assert_eq!(
        LoginEdit::typed("totp", -1, "x".into()),
        Some(LoginEdit::Secret(SecretSlot::Totp, "x".into()))
    );
    assert_eq!(LoginEdit::typed("uri", -1, "x".into()), None, "(uri): expected an index");
    assert_eq!(LoginEdit::typed("colour", 0, "x".into()), None);
    assert_eq!(
        LoginEdit::toggled("generator-class", 4, true),
        Some(LoginEdit::GeneratorClass(4, true))
    );
    assert_eq!(LoginEdit::toggled("show-password", 0, true), Some(LoginEdit::ShowPassword(true)));
    assert_eq!(LoginEdit::toggled("colour", 0, true), None);
    assert_eq!(LoginEdit::row("uri", None), Some(LoginEdit::AddUri));
    assert_eq!(LoginEdit::row("custom", Some(1)), Some(LoginEdit::RemoveCustom(1)));
    assert_eq!(LoginEdit::row("custom", Some(-1)), None, "(negative index): expected none");
    assert_eq!(SecretSlot::named("notes"), Some(SecretSlot::Notes));
}
