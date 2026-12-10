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

/// The work area of a 1366 x 768 screen at 125 % scale with a 48 px taskbar, in logical
/// pixels: a small laptop screen as it is commonly set up.
const SMALL_SCREEN_WORK_AREA: f32 = 566.0;

/// The example whose list is long enough to scroll on that screen.
const LONG_LIST_REQUEST: &str = "reload-many-keys.json";

/// Opens the dialog on `file`, no taller than `height_limit`, and draws it once; returns
/// what went wrong.
fn render_request(
    display: &HeadlessDisplay,
    file: &Path,
    name: &str,
    height_limit: f32,
) -> Vec<String> {
    let place = format!("(request {name}, limit {height_limit} px)");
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
    let prompt_view = view::describe(&request);
    dress(&window, &prompt_view, height_limit);
    if let Err(error) = window.show() {
        return vec![format!("{place}: expected the window shown | received: {error}")];
    }
    window.invoke_report_list();
    let (width, height) =
        (whole_pixels(window.get_natural_width()), whole_pixels(window.get_natural_height()));
    let place = format!("(request {name}, limit {height_limit} px, {width} x {height} px)");
    let mut failures = controls_in_view(&window, &prompt_view, &place);
    if name == LONG_LIST_REQUEST && !window.get_list_overflows() {
        failures.push(format!(
            "{place}: expected its list to scroll, so a list that gives way is covered | \
             received: the whole list in view"
        ));
    }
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

/// Checks the line under the buttons in each state of the hold and with each keys hint
/// (where the keyboard starts on a button, and on the list): it says the right thing,
/// ends inside the window and shows its whole text. A long list must give way to it
/// (issue 17).
fn controls_in_view(window: &PromptWindow, prompt_view: &PromptView, place: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let states = [
        ("during the hold", false, false, view::HOLD_HINT.to_owned(), false),
        ("with only keys held", true, false, view::KEY_HOLD_HINT.to_owned(), false),
        ("after the hold", true, true, prompt_view.keyboard_hint(false), false),
        ("after the hold, on the list", true, true, prompt_view.keyboard_hint(true), true),
    ];
    for (moment, armed, keys_armed, expected, on_list) in states {
        window.set_keys_hint(prompt_view.keyboard_hint(on_list).into());
        window.set_armed(armed);
        window.set_keys_armed(keys_armed);
        let shown = window.get_keys_line_text();
        if shown != expected {
            failures.push(format!(
                "{place} {moment}: expected the line to read {expected:?} | received: {shown:?}"
            ));
        }
        let (bottom, height) = (window.get_controls_bottom(), window.get_natural_height());
        if bottom > height + 0.5 {
            failures.push(format!(
                "{place} {moment}: expected the line under the buttons to end within the window \
                 height {height} px | received: it ends at {bottom} px"
            ));
        }
        if !window.get_keys_line_fits() {
            failures.push(format!(
                "{place} {moment}: expected the line under the buttons whole | received: \
                 {shown:?} cut short"
            ));
        }
    }
    // As the window shows it: held, from the first frame.
    window.set_keys_hint(prompt_view.keyboard_hint(false).into());
    window.set_armed(false);
    window.set_keys_armed(false);
    failures
}

#[test]
fn whole_pixels_rounds_up() {
    assert_eq!(whole_pixels(459.2), 460, "(whole pixels of 459.2): expected 460");
    assert_eq!(whole_pixels(-3.0), 0, "(whole pixels of -3.0): expected 0");
}

/// One test for every request: Slint's platform is set once per thread. Each renders on
/// a screen the system does not describe, on a small laptop screen, and at the smallest
/// height limit.
#[test]
fn every_request_renders() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let mut failures = Vec::new();
    // The last is the floor a tiny work area gets: the buttons must still fit (issue 67).
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    'requests: for file in request_files() {
        let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        for limit in limits {
            match catch_unwind(AssertUnwindSafe(|| render_request(&display, &file, &name, limit))) {
                Ok(found) => failures.extend(found),
                // Slint's state after a panic cannot be trusted: stop here.
                Err(payload) => {
                    let text = payload
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| payload.downcast_ref::<&str>().map(|text| (*text).to_owned()))
                        .unwrap_or_default();
                    failures
                        .push(format!("(request {name}): expected no panic | received: {text}"));
                    break 'requests;
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}
