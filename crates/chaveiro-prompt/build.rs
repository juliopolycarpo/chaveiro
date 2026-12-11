// SPDX-License-Identifier: GPL-3.0-or-later

//! Compiles the dialog to Rust.

use std::process::ExitCode;

use slint_build::{CompilerConfiguration, DefaultTranslationContext, EmbedResourcesKind};

fn main() -> ExitCode {
    let configuration = CompilerConfiguration::new()
        // One widget style on every system, so the dialog differs only in fonts and frame.
        .with_style("fluent".into())
        // The icons travel inside the executable; the dialog reads no file at run time.
        .embed_resources(EmbedResourcesKind::EmbedFiles)
        // The catalogs of `@tr(...)` travel inside it too: `<language>/LC_MESSAGES/
        // chaveiro-prompt.po` under the workspace's `locales/`, which also holds the Rust
        // text of the dialog (see `chaveiro-i18n`).
        .with_bundled_translations("../../locales")
        // A message is its English text alone, as in the Rust catalog, whichever component
        // shows it.
        .with_default_translation_context(DefaultTranslationContext::None);
    // `ui/slint-project.json` names the main file, the edition, and `@chaveiro`: the theme
    // and icons in the workspace's `ui/` directory, which the password manager window
    // shares.
    match slint_build::compile_with_config("ui", configuration) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("(ui/prompt.slint): expected it to compile | received: {error}");
            ExitCode::FAILURE
        }
    }
}
