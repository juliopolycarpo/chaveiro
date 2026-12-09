// SPDX-License-Identifier: GPL-3.0-or-later

//! Renders the dialog for every example request, at its natural size, with no display.
//!
//! Each request is read and shown as `chaveiro-prompt --request` shows it, then drawn
//! once. A request fails on a panic, on anything Slint logs (binding loops among it), and
//! on a blank frame.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use super::headless_display::HeadlessDisplay;
use super::*;

fn request_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("requests");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap_or_else(|error| {
            panic!("(requests): expected {} | received: {error}", root.display())
        })
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension == "json"))
        .collect();
    files.sort();
    files
}

/// A logical length as whole pixels, at the headless display's scale of 1.
fn whole_pixels(length: f32) -> u32 {
    // Lengths here are a few hundred pixels: the cast cannot truncate.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "small length")]
    let pixels = length.ceil().max(0.0) as u32;
    pixels
}

/// Opens the dialog on `file` and draws it once; returns what went wrong.
fn render_request(display: &HeadlessDisplay, file: &Path, name: &str) -> Vec<String> {
    let place = format!("(request {name})");
    let request = match read_request(Some(file)) {
        Ok(request) => request,
        Err(error) => return vec![format!("{place}: {error}")],
    };
    display.forget_windows();
    let window = match PromptWindow::new() {
        Ok(window) => window,
        Err(error) => {
            return vec![format!("{place}: expected the window to open | received: {error}")];
        }
    };
    dress(&window, &view::describe(&request), view::dialog_height_limit(None));
    if let Err(error) = window.show() {
        return vec![format!("{place}: expected the window shown | received: {error}")];
    }
    window.invoke_report_list();
    let (width, height) =
        (whole_pixels(window.get_natural_width()), whole_pixels(window.get_natural_height()));
    let place = format!("(request {name}, {width} x {height} px)");
    let mut failures = Vec::new();
    match display.render(width, height) {
        Ok(frame) if frame.foreground_pixels == 0 => failures.push(format!(
            "{place}: expected a frame with something drawn | received: a blank frame"
        )),
        Ok(_) => {}
        Err(error) => failures.push(format!("{place}: {error}")),
    }
    for message in display.take_log() {
        failures.push(format!("{place}: expected Slint to log nothing | received: {message}"));
    }
    failures
}

#[test]
fn whole_pixels_rounds_up() {
    assert_eq!(whole_pixels(459.2), 460, "(whole pixels of 459.2): expected 460");
    assert_eq!(whole_pixels(-3.0), 0, "(whole pixels of -3.0): expected 0");
}

/// One test for every request: Slint's platform is set once per thread.
#[test]
fn every_request_renders() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let mut failures = Vec::new();
    for file in request_files() {
        let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        match catch_unwind(AssertUnwindSafe(|| render_request(&display, &file, &name))) {
            Ok(found) => failures.extend(found),
            // Slint's state after a panic cannot be trusted: stop here.
            Err(payload) => {
                let text = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|text| (*text).to_owned()))
                    .unwrap_or_default();
                failures.push(format!("(request {name}): expected no panic | received: {text}"));
                break;
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}
