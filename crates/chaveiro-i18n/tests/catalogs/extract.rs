// SPDX-License-Identifier: GPL-3.0-or-later

//! Finds the messages marked for translation in Rust and Slint sources: `tr!("...")` and
//! `trn!("...", "...", n)` in Rust, `@tr("...")` in Slint.
//!
//! A small lexer skips comments, strings and character literals, so a mention of `tr!(` in
//! a comment or a string is not a message.

/// Which language a source file is written in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Syntax {
    Rust,
    Slint,
}

/// One marked message, as it stands in a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    pub(crate) context: Option<String>,
    pub(crate) id: String,
    pub(crate) plural_id: Option<String>,
    /// The line of the call, 1-based.
    pub(crate) line: usize,
    /// The `name = value` argument names of a Rust call; `None` for Slint, whose arguments
    /// are positional.
    pub(crate) argument_names: Option<Vec<String>>,
}

/// The messages in `source`.
///
/// # Errors
///
/// Returns `(source line N): expected … | received: …` when a call does not start with a
/// string literal.
pub(crate) fn scan(source: &str, syntax: Syntax) -> Result<Vec<Found>, String> {
    let mut lexer = Lexer { chars: source.chars().collect(), at: 0, syntax };
    let mut found = Vec::new();
    while lexer.at < lexer.chars.len() {
        let here = lexer.at;
        if lexer.skip_comment() || lexer.skip_literal() {
            continue;
        }
        let marker = match syntax {
            Syntax::Rust => ["trn!(", "tr!("].into_iter().find(|marker| lexer.starts_with(marker)),
            Syntax::Slint => lexer.starts_with("@tr(").then_some("@tr("),
        };
        match marker {
            Some(marker) if lexer.is_word_start(here) => {
                lexer.at += marker.chars().count();
                found.push(lexer.call(marker == "trn!(")?);
            }
            _ => lexer.at += 1,
        }
    }
    Ok(found)
}

struct Lexer {
    chars: Vec<char>,
    at: usize,
    syntax: Syntax,
}

impl Lexer {
    fn line(&self) -> usize {
        1 + self.chars.iter().take(self.at).filter(|c| **c == '\n').count()
    }

    fn fail(&self, expected: &str) -> String {
        let received: String = self.chars.iter().skip(self.at).take(24).collect();
        format!("(source line {}): expected {expected} | received: {received:?}", self.line())
    }

    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.at + offset).copied()
    }

    fn starts_with(&self, text: &str) -> bool {
        text.chars().enumerate().all(|(offset, c)| self.peek(offset) == Some(c))
    }

    /// True when the character before `position` cannot be part of a name, so a marker
    /// there is the macro and not the end of another one (`str!(`).
    fn is_word_start(&self, position: usize) -> bool {
        position == 0
            || self
                .chars
                .get(position - 1)
                .is_none_or(|before| !(before.is_alphanumeric() || *before == '_'))
    }

    /// Skips a comment at the cursor; true when there was one.
    fn skip_comment(&mut self) -> bool {
        if self.starts_with("//") {
            while self.peek(0).is_some_and(|c| c != '\n') {
                self.at += 1;
            }
            return true;
        }
        if self.starts_with("/*") {
            let mut depth = 0usize;
            while self.at < self.chars.len() {
                if self.starts_with("/*") {
                    depth += 1;
                    self.at += 2;
                } else if self.starts_with("*/") {
                    depth -= 1;
                    self.at += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    self.at += 1;
                }
            }
            return true;
        }
        false
    }

    /// Skips a string or character literal at the cursor; true when there was one.
    fn skip_literal(&mut self) -> bool {
        match self.peek(0) {
            Some('"') => {
                self.at += 1;
                while let Some(c) = self.peek(0) {
                    self.at += if c == '\\' { 2 } else { 1 };
                    if c == '"' {
                        break;
                    }
                }
                true
            }
            Some('r')
                if self.syntax == Syntax::Rust
                    && self.is_word_start(self.at)
                    && matches!(self.peek(1), Some('"' | '#')) =>
            {
                let mut hashes = 0;
                while self.peek(1 + hashes) == Some('#') {
                    hashes += 1;
                }
                if self.peek(1 + hashes) != Some('"') {
                    self.at += 1;
                    return true;
                }
                let closing: String =
                    std::iter::once('"').chain("#".repeat(hashes).chars()).collect();
                self.at += 2 + hashes;
                while self.at < self.chars.len() && !self.starts_with(&closing) {
                    self.at += 1;
                }
                self.at += closing.chars().count();
                true
            }
            Some('\'') if self.syntax == Syntax::Rust => {
                // A character literal (`'x'`, `'\n'`, `'\u{b7}'`) or a lifetime (`'a`).
                if self.peek(1) == Some('\\') {
                    self.at += 2;
                    while self.peek(0).is_some_and(|c| c != '\'') {
                        self.at += 1;
                    }
                    self.at += 1;
                } else if self.peek(2) == Some('\'') {
                    self.at += 3;
                } else {
                    self.at += 1;
                }
                true
            }
            _ => false,
        }
    }

    fn skip_space(&mut self) {
        loop {
            while self.peek(0).is_some_and(char::is_whitespace) {
                self.at += 1;
            }
            if !self.skip_comment() {
                break;
            }
        }
    }

    /// Reads the message of a call whose `(` was just consumed.
    fn call(&mut self, with_plural: bool) -> Result<Found, String> {
        let line = self.line();
        self.skip_space();
        let first = self.string()?;
        self.skip_space();
        let (context, id) = if self.starts_with("=>") {
            self.at += 2;
            self.skip_space();
            (Some(first), self.string()?)
        } else {
            (None, first)
        };
        self.skip_space();
        let mut plural_id = None;
        match self.syntax {
            Syntax::Rust if with_plural => {
                if self.peek(0) != Some(',') {
                    return Err(self.fail("a comma and the plural text after the singular"));
                }
                self.at += 1;
                self.skip_space();
                plural_id = Some(self.string()?);
            }
            Syntax::Slint if self.peek(0) == Some('|') => {
                self.at += 1;
                self.skip_space();
                plural_id = Some(self.string()?);
            }
            _ => {}
        }
        let argument_names = (self.syntax == Syntax::Rust).then(|| self.argument_names());
        Ok(Found { context, id, plural_id, line, argument_names })
    }

    /// The names of the `name = value` arguments up to the call's closing parenthesis. It
    /// only looks ahead: the scan goes on through the arguments afterwards, so a message
    /// used as an argument of another one is found as well.
    fn argument_names(&mut self) -> Vec<String> {
        let begin = self.at;
        let names = self.look_for_argument_names();
        self.at = begin;
        names
    }

    fn look_for_argument_names(&mut self) -> Vec<String> {
        let mut names = Vec::new();
        let mut depth = 0usize;
        while let Some(c) = self.peek(0) {
            if self.skip_comment() || self.skip_literal() {
                continue;
            }
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                ',' if depth == 0 => {
                    self.at += 1;
                    self.skip_space();
                    let start = self.at;
                    while self.peek(0).is_some_and(|c| c.is_alphanumeric() || c == '_') {
                        self.at += 1;
                    }
                    let name: String =
                        self.chars.iter().skip(start).take(self.at - start).collect();
                    self.skip_space();
                    if !name.is_empty() && self.peek(0) == Some('=') && self.peek(1) != Some('=') {
                        names.push(name);
                    }
                    continue;
                }
                _ => {}
            }
            self.at += 1;
        }
        names
    }

    /// Reads a string literal and resolves its escapes.
    fn string(&mut self) -> Result<String, String> {
        if self.peek(0) != Some('"') {
            return Err(self.fail("a string literal as the message"));
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.peek(0) else {
                return Err(self.fail("the closing quote of the message"));
            };
            self.at += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let Some(escape) = self.peek(0) else {
                        return Err(self.fail("an escape"));
                    };
                    self.at += 1;
                    match escape {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        '0' => out.push('\0'),
                        '\\' | '"' | '\'' => out.push(escape),
                        'u' => out.push(self.unicode_escape()?),
                        '\n' => {
                            // A line continuation drops the newline and the indent.
                            while self.peek(0).is_some_and(char::is_whitespace) {
                                self.at += 1;
                            }
                        }
                        other => {
                            self.at -= 1;
                            return Err(self.fail(&format!(
                                "a known escape (\\n \\t \\\\ \\\" \\u{{..}} or a line end) | received: \\{other}; \
                                 the message"
                            )));
                        }
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn unicode_escape(&mut self) -> Result<char, String> {
        if self.peek(0) != Some('{') {
            return Err(self.fail("\\u{hex}"));
        }
        self.at += 1;
        let mut digits = String::new();
        while let Some(c) = self.peek(0) {
            self.at += 1;
            if c == '}' {
                break;
            }
            digits.push(c);
        }
        u32::from_str_radix(&digits, 16).ok().and_then(char::from_u32).ok_or_else(|| {
            self.fail(&format!(
                "a valid code point in \\u{{..}} | received: {digits:?}; the message"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_calls_are_found_with_context_plural_and_argument_names() {
        let source = r#"
            let a = tr!("Deny");
            let b = tr!("menu" => "Open {file}", file = name(1, 2));
            let c = trn!("{count} day", "{count} days", n, count = n);
            let d = str!("not ours");
            // tr!("in a comment")
            let e = "tr!(\"in a string\")";
            let f = tr!("two \
                         lines \u{2019}");
        "#;

        let found = scan(source, Syntax::Rust).unwrap();

        let ids: Vec<_> = found.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["Deny", "Open {file}", "{count} day", "two lines \u{2019}"]);
        assert_eq!(found[1].context.as_deref(), Some("menu"));
        assert_eq!(found[1].argument_names.as_deref(), Some(&["file".to_owned()][..]));
        assert_eq!(found[2].plural_id.as_deref(), Some("{count} days"));
        assert_eq!(found[2].argument_names.as_deref(), Some(&["count".to_owned()][..]));
        assert_eq!(found[0].line, 2);
    }

    #[test]
    fn slint_calls_are_found_with_context_and_plural() {
        let source = r#"
            Text { text: @tr("Keep unlocked"); }
            Text { text: @tr("{} min", minutes); } // @tr("no")
            Text { text: @tr("ctx" => "{n} item" | "{n} items" % n); }
        "#;

        let found = scan(source, Syntax::Slint).unwrap();

        let ids: Vec<_> = found.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["Keep unlocked", "{} min", "{n} item"]);
        assert_eq!(found[2].context.as_deref(), Some("ctx"));
        assert_eq!(found[2].plural_id.as_deref(), Some("{n} items"));
        assert_eq!(found[0].argument_names, None);
    }

    #[test]
    fn a_call_without_a_string_literal_is_refused_with_its_line() {
        let error = scan("\n\nlet a = tr!(message);", Syntax::Rust).unwrap_err();

        assert!(error.starts_with("(source line 3): expected a string literal"), "{error}");
    }

    #[test]
    fn a_message_used_as_an_argument_of_another_is_found() {
        let source = r#"let a = tr!("Outer {inner}", inner = tr!("Inner {x}", x = 1), more = 2);"#;

        let found = scan(source, Syntax::Rust).unwrap();

        let ids: Vec<_> = found.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["Outer {inner}", "Inner {x}"]);
        assert_eq!(
            found[0].argument_names.as_deref(),
            Some(&["inner".to_owned(), "more".to_owned()][..]),
            "(arguments of the outer call)"
        );
        assert_eq!(found[1].argument_names.as_deref(), Some(&["x".to_owned()][..]));
    }

    #[test]
    fn lifetimes_and_character_literals_do_not_hide_a_call() {
        let source = "fn f<'a>(x: &'a str) -> char { let c = '\"'; let d = tr!(\"After\"); c }";

        let found = scan(source, Syntax::Rust).unwrap();

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "After");
    }
}
