// SPDX-License-Identifier: GPL-3.0-or-later

//! Compiles the window to Rust.

use std::process::ExitCode;

use slint_build::{CompilerConfiguration, EmbedResourcesKind};

fn main() -> ExitCode {
    let configuration = CompilerConfiguration::new()
        // The approval dialog's style, so the two windows read as one program.
        .with_style("fluent".into())
        // The icons travel inside the executable; the window reads no file at run time.
        .embed_resources(EmbedResourcesKind::EmbedFiles);
    // `ui/slint-project.json` names the main file, the edition, and `@chaveiro`: the theme
    // and icons in the workspace's `ui/` directory, shared with the approval dialog.
    match slint_build::compile_with_config("ui", configuration) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("(ui/app.slint): expected it to compile | received: {error}");
            ExitCode::FAILURE
        }
    }
}
