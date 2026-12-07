// SPDX-License-Identifier: GPL-3.0-or-later

//! Compiles the dialog to Rust.

use std::process::ExitCode;

use slint_build::{CompilerConfiguration, EmbedResourcesKind};

fn main() -> ExitCode {
    let configuration = CompilerConfiguration::new()
        // One widget style on every system, so the dialog differs only in fonts and frame.
        .with_style("fluent".into())
        .with_edition((1, 19))
        // The icons travel inside the executable; the dialog reads no file at run time.
        .embed_resources(EmbedResourcesKind::EmbedFiles);
    match slint_build::compile_with_config("ui/prompt.slint", configuration) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("(ui/prompt.slint): expected it to compile | received: {error}");
            ExitCode::FAILURE
        }
    }
}
