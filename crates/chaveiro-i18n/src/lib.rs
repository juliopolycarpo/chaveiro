// SPDX-License-Identifier: GPL-3.0-or-later

//! Translated text for the programs that talk to the user: the approval dialog, the window
//! and the command line.
//!
//! English is the source and the fallback. The text of each program is a gettext catalog
//! (`locales/<language>/LC_MESSAGES/<program>.po`) embedded in the executable at build
//! time, so no file is read at run time and no gettext library is linked. Slint's compiler
//! reads the same files for the `@tr(...)` text of the `.slint` files; Rust text goes
//! through [`tr!`] and [`trn!`], which look the English text up in the catalog of the
//! language in use and return it unchanged when the catalog has no entry.
//!
//! ```ignore
//! // In the root of a crate that has text to translate:
//! pub(crate) static CATALOG: chaveiro_i18n::Catalog = chaveiro_i18n::catalog!("chaveiro-prompt");
//!
//! let button: &'static str = tr!("Deny");
//! let line = tr!("Log in to {host} as {user}?", host = host, user = user);
//! let age = trn!("{count} minute", "{count} minutes", minutes, count = minutes);
//! ```
//!
//! The message in each macro call must be a string literal, so the template
//! (`locales/<program>.pot`) can be extracted from the sources. The test of this crate keeps
//! the template and the translations in step with the sources.
//!
//! - [`Language`]: the languages with a catalog, and how one is chosen.
//! - [`po`]: the `.po` format.

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt::{Display, Write as _};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

pub mod po;

/// A language the programs can speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    /// English, the language of the source text.
    English,
    /// Brazilian Portuguese.
    BrazilianPortuguese,
}

/// How many languages there are; the size of the arrays indexed by [`Language`].
const LANGUAGE_COUNT: usize = 2;

/// The environment variable the agent sets for the dialog and the window it starts, so they
/// speak the language the agent chose (its configuration, or the system's) even when their
/// own environment carries no `LANG`, as under a systemd user service or the WSL bridge.
pub const LANGUAGE_VARIABLE: &str = "CHAVEIRO_LANGUAGE";

impl Language {
    /// Every language, English first.
    pub const ALL: [Self; LANGUAGE_COUNT] = [Self::English, Self::BrazilianPortuguese];

    /// The name of the language in a catalog's directory and in `language` of the
    /// configuration: `en`, `pt-BR`.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::BrazilianPortuguese => "pt-BR",
        }
    }

    /// The `Plural-Forms` header the catalog of this language must carry.
    #[must_use]
    pub const fn plural_forms(self) -> &'static str {
        match self {
            Self::English => "nplurals=2; plural=(n != 1);",
            // Portuguese counts 0 and 1 as singular.
            Self::BrazilianPortuguese => "nplurals=2; plural=(n > 1);",
        }
    }

    /// Which plural form of a message `count` takes in this language.
    #[must_use]
    pub const fn plural_index(self, count: u64) -> usize {
        match self {
            Self::English => (count != 1) as usize,
            Self::BrazilianPortuguese => (count > 1) as usize,
        }
    }

    /// The language a tag such as `pt-BR`, `pt_BR.UTF-8` or `en` names: its first part
    /// decides, so every Portuguese is the Brazilian one until another catalog exists.
    /// `None` for a language without a catalog, and for `C` and `POSIX`.
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        let lowered = tag.trim().to_ascii_lowercase();
        let without_modifier = lowered.split(['.', '@']).next().unwrap_or_default();
        match without_modifier.split(['-', '_']).next().unwrap_or_default() {
            "en" => Some(Self::English),
            "pt" => Some(Self::BrazilianPortuguese),
            _ => None,
        }
    }

    /// The language to use: `explicit` (the configuration) first, then the value of
    /// [`LANGUAGE_VARIABLE`], then the first of `system_locales` that has a catalog, then
    /// English.
    #[must_use]
    pub fn choose<S: AsRef<str>>(
        explicit: Option<Self>,
        variable: Option<&str>,
        system_locales: impl IntoIterator<Item = S>,
    ) -> Self {
        explicit
            .or_else(|| variable.and_then(Self::from_tag))
            .or_else(|| {
                system_locales.into_iter().find_map(|locale| Self::from_tag(locale.as_ref()))
            })
            .unwrap_or(Self::English)
    }

    /// Like [`Language::choose`], reading [`LANGUAGE_VARIABLE`] and the system's languages
    /// (`LC_ALL`, `LC_MESSAGES` and `LANG` on Linux; the user's display languages on
    /// Windows and macOS).
    #[cfg(feature = "system")]
    #[must_use]
    pub fn detect(explicit: Option<Self>) -> Self {
        let variable = std::env::var(LANGUAGE_VARIABLE).ok();
        Self::choose(explicit, variable.as_deref(), sys_locale::get_locales())
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// A language that may change while the program runs, and is read from other threads: the
/// language the agent chose, which it passes to each dialog and window it starts, and which
/// a reload of its configuration can change.
#[derive(Debug, Default)]
pub struct LanguageCell(AtomicUsize);

impl LanguageCell {
    /// A cell holding `language`.
    #[must_use]
    pub const fn new(language: Language) -> Self {
        Self(AtomicUsize::new(language.index()))
    }

    /// The language held.
    #[must_use]
    pub fn get(&self) -> Language {
        Language::ALL.get(self.0.load(Ordering::Relaxed)).copied().unwrap_or(Language::English)
    }

    /// Replaces the language held.
    pub fn set(&self, language: Language) {
        self.0.store(language.index(), Ordering::Relaxed);
    }
}

/// The language of the process.
static PROCESS_LANGUAGE: LanguageCell = LanguageCell::new(Language::English);

thread_local! {
    /// A language that only this thread uses, for tests that run in several languages.
    static THREAD_LANGUAGE: Cell<Option<Language>> = const { Cell::new(None) };
}

/// The language the text of this thread comes in: the one [`with_language`] set for it, or
/// else the one of the process.
#[must_use]
pub fn language() -> Language {
    THREAD_LANGUAGE.with(Cell::get).unwrap_or_else(|| PROCESS_LANGUAGE.get())
}

/// Sets the language of the whole process. A program calls it once, at startup, before it
/// builds any text.
pub fn set_language(language: Language) {
    PROCESS_LANGUAGE.set(language);
}

/// Picks the language of the process as [`Language::detect`] does and makes it the one the
/// text comes in. A program calls it once, first thing, and returns the language for the
/// parts that need to be told, such as Slint's translations.
#[cfg(feature = "system")]
pub fn use_detected_language(explicit: Option<Language>) -> Language {
    let language = Language::detect(explicit);
    set_language(language);
    language
}

/// Runs `work` with the text of this thread in `language`, for a test of the wording in one
/// language. The thread's language is restored afterwards, also when `work` panics.
pub fn with_language<R>(language: Language, work: impl FnOnce() -> R) -> R {
    struct Restore(Option<Language>);
    impl Drop for Restore {
        fn drop(&mut self) {
            THREAD_LANGUAGE.with(|slot| slot.set(self.0));
        }
    }
    let _restore = Restore(THREAD_LANGUAGE.with(|slot| slot.replace(Some(language))));
    work()
}

/// The translations of one program, in every language.
///
/// Make one with [`catalog!`] in a `static` named `CATALOG` in the crate root.
pub struct Catalog {
    domain: &'static str,
    sources: [&'static str; LANGUAGE_COUNT],
    parsed: [OnceLock<HashMap<String, po::Entry>>; LANGUAGE_COUNT],
}

impl Catalog {
    /// A catalog of `domain` whose `.po` text for each language of [`Language::ALL`] is in
    /// `sources`. English has no text: it is the source. Use [`catalog!`].
    #[must_use]
    pub const fn new(domain: &'static str, sources: [&'static str; LANGUAGE_COUNT]) -> Self {
        Self { domain, sources, parsed: [const { OnceLock::new() }; LANGUAGE_COUNT] }
    }

    /// The name of the program the catalog is for, such as `chaveiro-prompt`.
    #[must_use]
    pub const fn domain(&self) -> &'static str {
        self.domain
    }

    /// The `.po` text of `language`; empty for English.
    #[must_use]
    pub fn source(&self, language: Language) -> &'static str {
        self.sources.get(language.index()).copied().unwrap_or_default()
    }

    /// The translated entry for a message in `language`, if there is one. A catalog that
    /// does not parse has none: the text falls back to English (the test of this crate
    /// refuses such a catalog before it ships).
    fn entry(
        &'static self,
        language: Language,
        context: Option<&str>,
        id: &str,
    ) -> Option<&'static po::Entry> {
        let slot = self.parsed.get(language.index())?;
        let entries = slot.get_or_init(|| {
            po::parse(self.source(language))
                .map(|catalog| po::index(catalog.entries))
                .unwrap_or_default()
        });
        entries.get(&po::message_key(context, id)).filter(|entry| entry.is_translated())
    }
}

/// The English text `id` in the language in use: the catalog's translation, or `id` itself
/// when there is none. Called by [`tr!`].
#[must_use]
pub fn translate(
    catalog: &'static Catalog,
    context: Option<&str>,
    id: &'static str,
) -> &'static str {
    catalog
        .entry(language(), context, id)
        .and_then(|entry| entry.strings.first())
        .map_or(id, String::as_str)
}

/// The form of a message for `count`, in the language in use. `singular` is the English
/// text of the message and its key in the catalog. Called by [`trn!`].
#[must_use]
pub fn translate_plural(
    catalog: &'static Catalog,
    context: Option<&str>,
    singular: &'static str,
    plural: &'static str,
    count: u64,
) -> &'static str {
    let english = if count == 1 { singular } else { plural };
    let language = language();
    catalog
        .entry(language, context, singular)
        .and_then(|entry| entry.strings.get(language.plural_index(count)))
        .map_or(english, String::as_str)
}

/// `template` with each `{name}` replaced by the argument of that name. `{{` and `}}` are a
/// brace each. A `{name}` with no argument stays as written, where a test or a reader
/// sees it.
#[must_use]
pub fn format_named(template: &str, arguments: &[(&str, &dyn Display)]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(start) = rest.find(['{', '}']) {
        out.push_str(rest.get(..start).unwrap_or_default());
        let tail = rest.get(start..).unwrap_or_default();
        if let Some(after) = tail.strip_prefix("{{") {
            out.push('{');
            rest = after;
        } else if let Some(after) = tail.strip_prefix("}}") {
            out.push('}');
            rest = after;
        } else if let Some(after_open) = tail.strip_prefix('{')
            && let Some(close) = after_open.find('}')
        {
            let name = after_open.get(..close).unwrap_or_default();
            match arguments.iter().find(|(argument, _)| *argument == name) {
                Some((_, value)) => {
                    let _ = write!(out, "{value}");
                }
                None => {
                    let _ = write!(out, "{{{name}}}");
                }
            }
            rest = after_open.get(close + 1..).unwrap_or_default();
        } else {
            // A lone brace: keep it and go on.
            out.push_str(tail.get(..1).unwrap_or_default());
            rest = tail.get(1..).unwrap_or_default();
        }
    }
    out.push_str(rest);
    out
}

/// The placeholders of a message, sorted: the names of `{name}` for Rust text, and the
/// positions of `{}` and `{0}` for Slint text. A translation must have the same ones as
/// the English text, or an argument is lost or left unfilled.
#[must_use]
pub fn placeholders(template: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut unnamed = 0usize;
    let mut rest = template;
    while let Some(start) = rest.find(['{', '}']) {
        let tail = rest.get(start..).unwrap_or_default();
        if let Some(after) = tail.strip_prefix("{{").or_else(|| tail.strip_prefix("}}")) {
            rest = after;
        } else if let Some(after_open) = tail.strip_prefix('{')
            && let Some(close) = after_open.find('}')
        {
            let name = after_open.get(..close).unwrap_or_default();
            if name.is_empty() {
                found.push(unnamed.to_string());
                unnamed += 1;
            } else {
                found.push(name.to_owned());
            }
            rest = after_open.get(close + 1..).unwrap_or_default();
        } else {
            rest = tail.get(1..).unwrap_or_default();
        }
    }
    found.sort();
    found
}

/// Declares the [`Catalog`] of a program, embedding its `.po` file of every language.
///
/// ```ignore
/// pub(crate) static CATALOG: chaveiro_i18n::Catalog = chaveiro_i18n::catalog!("chaveiro-prompt");
/// ```
///
/// The files are `locales/<language>/LC_MESSAGES/<domain>.po` in the workspace, found
/// from the crate's directory (`crates/<crate>`).
#[macro_export]
macro_rules! catalog {
    ($domain:literal) => {
        $crate::Catalog::new(
            $domain,
            [
                "",
                include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../locales/pt-BR/LC_MESSAGES/",
                    $domain,
                    ".po"
                )),
            ],
        )
    };
}

/// The text of a message in the language in use.
///
/// Without arguments it gives a `&'static str`; with `name = value` arguments it gives a
/// `String` with each `{name}` of the message filled. The message is a string literal, in
/// English; a leading `"context" =>` tells apart two uses of the same English text. It looks
/// the message up in `crate::CATALOG`.
// `crate::CATALOG` is meant to name the catalog of the crate that calls the macro.
#[allow(clippy::crate_in_macro_def)]
#[macro_export]
macro_rules! tr {
    ($context:literal => $message:literal $(,)?) => {
        $crate::translate(&crate::CATALOG, ::core::option::Option::Some($context), $message)
    };
    ($message:literal $(,)?) => {
        $crate::translate(&crate::CATALOG, ::core::option::Option::None, $message)
    };
    ($context:literal => $message:literal, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::format_named(
            $crate::translate(&crate::CATALOG, ::core::option::Option::Some($context), $message),
            &[$((::core::stringify!($name), &$value as &dyn ::core::fmt::Display)),+],
        )
    };
    ($message:literal, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::format_named(
            $crate::translate(&crate::CATALOG, ::core::option::Option::None, $message),
            &[$((::core::stringify!($name), &$value as &dyn ::core::fmt::Display)),+],
        )
    };
}

/// A message with a plural form: `trn!("{count} minute", "{count} minutes", n, count = n)`.
///
/// `n` is the `u64` that picks the form; the `name = value` arguments fill the placeholders
/// as in [`tr!`].
// `crate::CATALOG` is meant to name the catalog of the crate that calls the macro.
#[allow(clippy::crate_in_macro_def)]
#[macro_export]
macro_rules! trn {
    ($singular:literal, $plural:literal, $count:expr $(, $name:ident = $value:expr)* $(,)?) => {{
        let count: u64 = $count;
        $crate::format_named(
            $crate::translate_plural(
                &crate::CATALOG,
                ::core::option::Option::None,
                $singular,
                $plural,
                count,
            ),
            &[$((::core::stringify!($name), &$value as &dyn ::core::fmt::Display)),*],
        )
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    static SAMPLE: Catalog = Catalog::new(
        "sample",
        [
            "",
            "msgid \"\"\nmsgstr \"\"\n\"Plural-Forms: nplurals=2; plural=(n > 1);\\n\"\n\n\
             msgid \"Deny\"\nmsgstr \"Negar\"\n\n\
             msgid \"Maybe\"\nmsgstr \"\"\n\n\
             msgctxt \"menu\"\nmsgid \"Open\"\nmsgstr \"Abrir\"\n\n\
             msgid \"{count} day\"\nmsgid_plural \"{count} days\"\n\
             msgstr[0] \"{count} dia\"\nmsgstr[1] \"{count} dias\"\n",
        ],
    );

    fn deny() -> &'static str {
        translate(&SAMPLE, None, "Deny")
    }

    #[test]
    fn a_message_is_translated_in_the_language_of_the_thread() {
        assert_eq!(with_language(Language::English, deny), "Deny");
        assert_eq!(with_language(Language::BrazilianPortuguese, deny), "Negar");
    }

    #[test]
    fn a_message_without_an_entry_or_a_translation_stays_english() {
        with_language(Language::BrazilianPortuguese, || {
            assert_eq!(translate(&SAMPLE, None, "Unknown"), "Unknown");
            assert_eq!(translate(&SAMPLE, None, "Maybe"), "Maybe");
        });
    }

    #[test]
    fn a_context_tells_two_uses_of_the_same_text_apart() {
        with_language(Language::BrazilianPortuguese, || {
            assert_eq!(translate(&SAMPLE, Some("menu"), "Open"), "Abrir");
            assert_eq!(translate(&SAMPLE, None, "Open"), "Open");
        });
    }

    #[test]
    fn the_plural_form_follows_the_language_rule() {
        let days = |count| translate_plural(&SAMPLE, None, "{count} day", "{count} days", count);

        assert_eq!(with_language(Language::English, || days(1)), "{count} day");
        assert_eq!(with_language(Language::English, || days(0)), "{count} days");
        // Portuguese counts zero as singular; English does not.
        assert_eq!(with_language(Language::BrazilianPortuguese, || days(0)), "{count} dia");
        assert_eq!(with_language(Language::BrazilianPortuguese, || days(2)), "{count} dias");
    }

    #[test]
    fn a_language_cell_holds_the_last_language_set() {
        let cell = LanguageCell::new(Language::English);
        assert_eq!(cell.get(), Language::English);

        cell.set(Language::BrazilianPortuguese);

        assert_eq!(cell.get(), Language::BrazilianPortuguese);
        assert_eq!(LanguageCell::default().get(), Language::English);
    }

    #[test]
    fn with_language_restores_the_language_when_the_work_panics() {
        let panicked = std::panic::catch_unwind(|| {
            with_language(Language::BrazilianPortuguese, || panic!("(test): expected to unwind"));
        });

        assert!(panicked.is_err());
        // The process language is English unless a test set it.
        assert_eq!(THREAD_LANGUAGE.with(Cell::get), None);
    }

    #[test]
    fn arguments_fill_named_placeholders_and_braces_can_be_escaped() {
        let text = format_named("{a} and {{b}} and {a} {missing}", &[("a", &7)]);

        assert_eq!(text, "7 and {b} and 7 {missing}");
    }

    #[test]
    fn placeholders_are_listed_by_name_or_position() {
        assert_eq!(placeholders("{b} of {a} {{x}}"), ["a", "b"]);
        assert_eq!(placeholders("{} then {}"), ["0", "1"]);
        assert!(placeholders("no braces").is_empty());
    }

    #[test]
    fn a_tag_names_the_language_of_its_first_part() {
        assert_eq!(Language::from_tag("pt-BR"), Some(Language::BrazilianPortuguese));
        assert_eq!(Language::from_tag("pt_PT.UTF-8"), Some(Language::BrazilianPortuguese));
        assert_eq!(Language::from_tag("EN-us"), Some(Language::English));
        assert_eq!(Language::from_tag("fr_FR@euro"), None);
        assert_eq!(Language::from_tag("C"), None);
        assert_eq!(Language::from_tag(""), None);
    }

    #[test]
    fn the_configuration_beats_the_variable_and_the_variable_beats_the_system() {
        let system = ["fr-FR", "pt-BR"];

        assert_eq!(
            Language::choose(Some(Language::English), Some("pt"), system),
            Language::English
        );
        assert_eq!(Language::choose(None, Some("pt"), ["en"]), Language::BrazilianPortuguese);
        // The first system language that has a catalog; one that does not is passed over.
        assert_eq!(Language::choose(None, None, system), Language::BrazilianPortuguese);
        assert_eq!(Language::choose(None, Some("xx"), ["de"]), Language::English);
    }

    #[test]
    fn every_language_has_a_unique_tag_and_an_index_in_all() {
        for (index, language) in Language::ALL.into_iter().enumerate() {
            assert_eq!(
                language.index(),
                index,
                "(language {}): expected its index in ALL",
                language.tag()
            );
            assert_eq!(Language::from_tag(language.tag()), Some(language));
        }
    }
}
