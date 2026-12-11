// SPDX-License-Identifier: GPL-3.0-or-later

//! The gettext `.po` text format: just enough to read the catalogs bundled in the programs.
//!
//! The same files feed Slint's `@tr` (its compiler reads them at build time), so they are
//! ordinary gettext catalogs. This reader covers what those files use: comments and flags,
//! `msgctxt`, `msgid`, `msgid_plural`, `msgstr` and `msgstr[N]`, quoted strings continued
//! over several lines, and the escapes `\\`, `\"`, `\n`, `\t` and `\r`. Obsolete entries
//! (`#~`) are skipped.

use std::collections::HashMap;

/// One message of a catalog.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    /// The `msgctxt`, which tells apart two uses of the same English text.
    pub context: Option<String>,
    /// The English text, the `msgid`.
    pub id: String,
    /// The English plural, the `msgid_plural`, for a message that has plural forms.
    pub plural_id: Option<String>,
    /// The translation: one string, or one per plural form. Empty strings mean untranslated.
    pub strings: Vec<String>,
    /// True when the entry is flagged `fuzzy`: a guess that nobody confirmed.
    pub fuzzy: bool,
    /// The `#:` reference lines, such as `crates/chaveiro-prompt/src/view.rs`.
    pub references: Vec<String>,
}

impl Entry {
    /// True when every string of the entry has been translated and none is a guess.
    #[must_use]
    pub fn is_translated(&self) -> bool {
        !self.fuzzy && !self.strings.is_empty() && self.strings.iter().all(|s| !s.is_empty())
    }
}

/// A parsed catalog: the header entry and the messages.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalog {
    /// The comment lines before the header, without their `# `.
    pub header_comments: Vec<String>,
    /// The header's `Name: value` lines, in file order.
    pub header: Vec<(String, String)>,
    /// The messages, in file order.
    pub entries: Vec<Entry>,
}

impl Catalog {
    /// The value of a header line, such as `Plural-Forms`.
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.header.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
    }
}

/// The key a message is found by: the context and the English text.
#[must_use]
pub fn message_key(context: Option<&str>, id: &str) -> String {
    match context {
        // EOT separates the two, as gettext's own `.mo` lookup does.
        Some(context) => format!("{context}\u{4}{id}"),
        None => id.to_owned(),
    }
}

/// The entries of a catalog by [`message_key`], for lookups.
pub(crate) fn index(entries: Vec<Entry>) -> HashMap<String, Entry> {
    entries
        .into_iter()
        .map(|entry| (message_key(entry.context.as_deref(), &entry.id), entry))
        .collect()
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Field {
    Context,
    Id,
    PluralId,
    String(usize),
}

/// Parses `.po` text.
///
/// # Errors
///
/// Returns `(po line N): expected … | received: …` for the first line that is not part of
/// the format above.
pub fn parse(text: &str) -> Result<Catalog, String> {
    let mut catalog = Catalog::default();
    let mut entries: Vec<Entry> = Vec::new();
    let mut current: Option<Entry> = None;
    // The field a continuation line (a bare quoted string) belongs to.
    let mut field: Option<Field> = None;
    let mut pending_fuzzy = false;
    let mut pending_references: Vec<String> = Vec::new();
    let mut leading_comments: Vec<String> = Vec::new();
    let mut seen_entry = false;

    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim();
        let fail = |expected: &str| {
            format!("(po line {number}): expected {expected} | received: {line:?}")
        };
        if line.is_empty() {
            continue;
        }
        if line.starts_with("#~") {
            // An obsolete entry: nothing to translate.
            continue;
        }
        if let Some(rest) = line.strip_prefix("#,") {
            if rest.split(',').any(|flag| flag.trim() == "fuzzy") {
                pending_fuzzy = true;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("#:") {
            pending_references.extend(rest.split_whitespace().map(str::to_owned));
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            if !seen_entry {
                leading_comments.push(rest.strip_prefix(' ').unwrap_or(rest).to_owned());
            }
            continue;
        }
        if line.starts_with('"') {
            let (Some(entry), Some(field)) = (current.as_mut(), field) else {
                return Err(fail("a string after msgid, msgctxt or msgstr"));
            };
            let piece = unquote(line).map_err(|expected| fail(&expected))?;
            append(entry, field, &piece);
            continue;
        }
        let (keyword, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let rest = rest.trim();
        let (next_field, begins_entry) = match keyword {
            "msgctxt" => (Field::Context, true),
            // A msgid starts an entry unless a msgctxt just opened it.
            "msgid" => (Field::Id, current.as_ref().is_none_or(|entry| !waits_for_its_id(entry))),
            "msgid_plural" => (Field::PluralId, false),
            "msgstr" => (Field::String(0), false),
            other => {
                let form = other
                    .strip_prefix("msgstr[")
                    .and_then(|rest| rest.strip_suffix(']'))
                    .and_then(|number| number.parse::<usize>().ok());
                match form {
                    Some(form) => (Field::String(form), false),
                    None => {
                        return Err(fail(
                            "a comment, msgctxt, msgid, msgid_plural, msgstr or a string",
                        ));
                    }
                }
            }
        };
        if begins_entry {
            if let Some(entry) = current.take() {
                entries.push(entry);
            }
            seen_entry = true;
            current = Some(Entry {
                fuzzy: std::mem::take(&mut pending_fuzzy),
                references: std::mem::take(&mut pending_references),
                ..Entry::default()
            });
        }
        let Some(entry) = current.as_mut() else {
            return Err(fail("msgid or msgctxt to start an entry"));
        };
        let piece = unquote(rest).map_err(|expected| fail(&expected))?;
        field = Some(next_field);
        match next_field {
            Field::Context => entry.context = Some(String::new()),
            Field::Id => {}
            Field::PluralId => entry.plural_id = Some(String::new()),
            Field::String(form) => {
                if entry.strings.len() <= form {
                    entry.strings.resize(form + 1, String::new());
                }
            }
        }
        append(entry, next_field, &piece);
    }
    entries.extend(current);

    // The header is the entry whose msgid is empty and carries no context.
    if let Some(position) = entries.iter().position(|e| e.id.is_empty() && e.context.is_none()) {
        let header = entries.remove(position);
        let lines = header.strings.first().map_or("", String::as_str);
        for line in lines.lines() {
            if let Some((name, value)) = line.split_once(':') {
                catalog.header.push((name.trim().to_owned(), value.trim().to_owned()));
            }
        }
        catalog.header_comments = leading_comments;
    }
    catalog.entries = entries;
    Ok(catalog)
}

/// True for an entry that has a `msgctxt` and nothing else yet: the `msgid` that follows
/// belongs to it. Any other `msgid` starts a new entry.
fn waits_for_its_id(entry: &Entry) -> bool {
    entry.context.is_some() && entry.id.is_empty() && entry.strings.is_empty()
}

fn append(entry: &mut Entry, field: Field, piece: &str) {
    match field {
        Field::Context => entry.context.get_or_insert_with(String::new).push_str(piece),
        Field::Id => entry.id.push_str(piece),
        Field::PluralId => entry.plural_id.get_or_insert_with(String::new).push_str(piece),
        Field::String(form) => {
            if let Some(string) = entry.strings.get_mut(form) {
                string.push_str(piece);
            }
        }
    }
}

/// The text of one quoted string, with its escapes resolved.
fn unquote(text: &str) -> Result<String, String> {
    let inner = text
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or_else(|| "a string between double quotes".to_owned())?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            other => {
                return Err(format!(
                    "one of the escapes \\\\ \\\" \\n \\t \\r | received: \\{other:?}"
                ));
            }
        }
    }
    Ok(out)
}

/// `text` as a quoted `.po` string.
#[must_use]
pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"# A header comment.
# Second line.
msgid ""
msgstr ""
"Content-Type: text/plain; charset=UTF-8\n"
"Plural-Forms: nplurals=2; plural=(n > 1);\n"

#: crates/x/src/a.rs
msgid "Deny"
msgstr "Negar"

#, fuzzy
msgid "Maybe"
msgstr "Talvez"

msgctxt "button"
msgid "Save"
msgstr "Salvar"

msgid "One day"
msgid_plural "{n} days"
msgstr[0] "Um dia"
msgstr[1] "{n} dias"

msgid "Two "
"lines\n"
msgstr "Duas "
"linhas\n"

#~ msgid "Gone"
#~ msgstr "Ido"
"#;

    #[test]
    fn a_catalog_with_every_kind_of_entry_is_read() {
        let catalog = parse(SAMPLE).unwrap();

        assert_eq!(catalog.header_comments, ["A header comment.", "Second line."]);
        assert_eq!(catalog.header_value("Plural-Forms"), Some("nplurals=2; plural=(n > 1);"));
        let ids: Vec<_> = catalog.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["Deny", "Maybe", "Save", "One day", "Two lines\n"]);
        assert_eq!(catalog.entries[0].strings, ["Negar"]);
        assert_eq!(catalog.entries[0].references, ["crates/x/src/a.rs"]);
        assert!(catalog.entries[1].fuzzy && !catalog.entries[1].is_translated());
        assert_eq!(catalog.entries[2].context.as_deref(), Some("button"));
        assert_eq!(catalog.entries[3].plural_id.as_deref(), Some("{n} days"));
        assert_eq!(catalog.entries[3].strings, ["Um dia", "{n} dias"]);
        assert_eq!(catalog.entries[4].strings, ["Duas linhas\n"]);
    }

    #[test]
    fn an_unknown_keyword_names_its_line() {
        let error = parse("msgid \"a\"\nmsgstrr \"b\"\n").unwrap_err();

        assert!(error.starts_with("(po line 2): expected"), "{error}");
        assert!(error.contains("msgstrr"), "{error}");
    }

    #[test]
    fn an_unknown_escape_is_refused() {
        let error = parse("msgid \"a\\q\"\nmsgstr \"b\"\n").unwrap_err();

        assert!(error.contains("(po line 1)"), "{error}");
    }

    #[test]
    fn quoting_and_unquoting_agree() {
        let text = "a \"quoted\" \\ line\nnext\ttab \u{2019}";

        assert_eq!(unquote(&quote(text)).unwrap(), text);
    }

    #[test]
    fn an_entry_is_translated_only_when_every_form_is() {
        let mut entry = Entry { strings: vec!["a".into(), String::new()], ..Entry::default() };
        assert!(!entry.is_translated());
        entry.strings[1] = "b".into();
        assert!(entry.is_translated());
    }
}
