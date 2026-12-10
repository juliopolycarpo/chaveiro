// SPDX-License-Identifier: GPL-3.0-or-later

//! Renders the dialog for every example request, at its natural size, with no display.
//!
//! Each request is read and shown as `chaveiro-prompt --request` shows it, then drawn
//! once. A request fails on a panic, on anything Slint logs (binding loops among it), and
//! on a blank frame.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use super::headless_display::HeadlessDisplay;
use super::hello_fake::FakeHello;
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
/// what went wrong. An unlock that offers Windows Hello is drawn twice: opened active, on
/// the waiting line, and opened inactive, on the password field and its button.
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
    let prompt_view = view::describe(&request);
    let openings: &[bool] = if prompt_view.offers_hello { &[true, false] } else { &[true] };
    openings
        .iter()
        .flat_map(|&opened_active| {
            let place = if opened_active { place.clone() } else { format!("{place} inactive") };
            render_view(display, &prompt_view, &place, name, height_limit, opened_active)
        })
        .collect()
}

/// Draws `prompt_view` once, as [`render_request`] describes.
fn render_view(
    display: &HeadlessDisplay,
    prompt_view: &PromptView,
    place: &str,
    name: &str,
    height_limit: f32,
    opened_active: bool,
) -> Vec<String> {
    display.forget_windows();
    let window = match PromptWindow::new() {
        Ok(window) => window,
        Err(error) => {
            return vec![format!("{place}: expected the window to open | received: {error}")];
        }
    };
    dress(&window, prompt_view, height_limit, opened_active);
    if let Err(error) = window.show() {
        return vec![format!("{place}: expected the window shown | received: {error}")];
    }
    window.invoke_report_list();
    let (width, height) =
        (whole_pixels(window.get_natural_width()), whole_pixels(window.get_natural_height()));
    let place = format!("{place} {width} x {height} px");
    let mut failures = controls_in_view(&window, prompt_view, &place);
    // Above the floor every example fits with only its list scrolling: the region above the
    // buttons scrolls on screens shorter than any common one, and cuts the list box when it
    // does.
    if height_limit > view::dialog_height_limit(Some(0.0)) && window.get_upper_scrolls() {
        failures.push(format!(
            "{place}: expected only the list to scroll | received: the region above the \
             buttons scrolls too, by {} px",
            window.get_upper_overflow()
        ));
    }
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

/// Opens the dialog on the example request `name` at `height_limit`, as the active window,
/// draws it once at the size it takes, and ends the hold, so that only the reading gate can
/// keep the approve button off.
fn open_armed(
    display: &HeadlessDisplay,
    name: &str,
    height_limit: f32,
) -> Result<(PromptWindow, PromptView), String> {
    open_armed_as(display, name, height_limit, true)
        .map(|(window, prompt_view, _)| (window, prompt_view))
}

/// The example request `name`, from the `requests` folder.
fn example_request(name: &str) -> Result<PromptRequest, String> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("requests").join(name);
    read_request(Some(&file)).map_err(|error| format!("(request {name}): {error}"))
}

/// Like [`open_armed`], opened active or not (`opened_active`); also returns the request.
fn open_armed_as(
    display: &HeadlessDisplay,
    name: &str,
    height_limit: f32,
    opened_active: bool,
) -> Result<(PromptWindow, PromptView, PromptRequest), String> {
    let place = format!("(request {name}, limit {height_limit} px)");
    let request = example_request(name)?;
    display.forget_windows();
    let window = PromptWindow::new()
        .map_err(|error| format!("{place}: expected the window to open | received: {error}"))?;
    let prompt_view = view::describe(&request);
    dress(&window, &prompt_view, height_limit, opened_active);
    window
        .show()
        .map_err(|error| format!("{place}: expected the window shown | received: {error}"))?;
    place_keyboard(&window, &prompt_view);
    redraw(display, &window)?;
    window.set_armed(true);
    window.set_keys_armed(true);
    Ok((window, prompt_view, request))
}

/// Draws `window` again at the size it takes, so that its layout follows what changed.
fn redraw(display: &HeadlessDisplay, window: &PromptWindow) -> Result<(), String> {
    display
        .render(whole_pixels(window.get_natural_width()), whole_pixels(window.get_natural_height()))
        .map(|_| ())
}

/// Presses and releases `key` in `window`, as the keyboard would.
fn press(window: &PromptWindow, key: slint::platform::Key) -> Result<(), String> {
    for event in [
        slint::platform::WindowEvent::KeyPressed { text: key.into() },
        slint::platform::WindowEvent::KeyReleased { text: key.into() },
    ] {
        window
            .window()
            .dispatch_event_with_result(event)
            .map_err(|error| format!("(key {key:?}): expected it delivered | received: {error}"))?;
    }
    Ok(())
}

/// Checks the reading gate of the caution request `name` at the smallest height limit:
/// the approve button stays off until the last line of the list has been on screen, and
/// End on the list brings that line into view (issue 67). `scrolls_in_box` is whether the
/// list is taller than its own box there, so each case covers what it is meant to. Returns
/// what went wrong.
fn reading_gate_at_floor(
    display: &HeadlessDisplay,
    name: &str,
    scrolls_in_box: bool,
) -> Vec<String> {
    let limit = view::dialog_height_limit(Some(0.0));
    let place = format!("(request {name}, limit {limit} px)");
    let (window, prompt_view) = match open_armed(display, name, limit) {
        Ok(opened) => opened,
        Err(error) => return vec![error],
    };
    if !prompt_view.must_read_to_end() {
        return vec![format!("{place}: expected a request with the reading gate | received: none")];
    }
    let mut failures = Vec::new();
    if window.get_facts_scroll() != scrolls_in_box || !window.get_upper_scrolls() {
        failures.push(format!(
            "{place}: expected the list to scroll in its own box: {scrolls_in_box}, and the \
             region above the buttons to scroll | received: {}, {}",
            window.get_facts_scroll(),
            window.get_upper_scrolls()
        ));
    }
    // Once the end has been on screen the list stays read, as `ListReading` keeps it.
    let mut end_seen = false;
    let mut check_gate = |moment: &str| {
        end_seen |= window.get_list_end_on_screen();
        if window.get_approve_enabled() && !end_seen {
            failures.push(format!(
                "{place} {moment}: expected the approve button off while the end of the list \
                 has not been on screen | received: it answers, the end hidden"
            ));
        }
    };
    check_gate("as it opens");
    // Page Down scrolls the list from wherever the keyboard is, the password field
    // included, without moving the focus to the list.
    for press_count in 1..=8 {
        if let Err(error) =
            press(&window, slint::platform::Key::PageDown).and_then(|()| redraw(display, &window))
        {
            return vec![format!("{place}: {error}")];
        }
        check_gate(&format!("after Page Down {press_count}"));
    }
    window.invoke_focus_list();
    if let Err(error) = redraw(display, &window) {
        return vec![format!("{place}: {error}")];
    }
    check_gate("with the keyboard on the list");
    if let Err(error) =
        press(&window, slint::platform::Key::End).and_then(|()| redraw(display, &window))
    {
        return vec![format!("{place}: {error}")];
    }
    check_gate("after End");
    let (shown, enabled) = (window.get_list_end_on_screen(), window.get_approve_enabled());
    if !shown || !enabled {
        failures.push(format!(
            "{place} after End: expected the end of the list on screen and the approve button \
             on | received: end on screen {shown}, button on {enabled}"
        ));
    }
    for message in display.take_log() {
        failures.push(format!("{place}: expected Slint to log nothing | received: {message}"));
    }
    failures
}

/// A long caution list whose box the region above the buttons hides at the floor, and a
/// short one that fits its own box but is hidden the same way: neither may be approved
/// before its end has been on screen.
#[test]
fn reading_gate_holds_at_the_smallest_height_limit() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let failures: Vec<String> = [("reload-loosen.json", true), ("policy-loosen-short.json", false)]
        .into_iter()
        .flat_map(|(name, scrolls_in_box)| reading_gate_at_floor(&display, name, scrolls_in_box))
        .collect();
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// Every caution request opens at the smallest height limit with the region above the
/// buttons at its top, so its question and warning are the first thing shown; and with the
/// approve button off while the list's end is out of sight. Where that region scrolls and
/// there is no password field, the keyboard starts on deny, not on the list: focusing the
/// list would scroll the question away. reload-loosen and forwarded-login-long-host, whose
/// list boxes are below the region's first view, must not arm their approve button.
#[test]
fn caution_dialogs_open_on_their_question_at_the_smallest_height_limit() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limit = view::dialog_height_limit(Some(0.0));
    let mut failures = Vec::new();
    let mut checked = Vec::new();
    for file in request_files() {
        let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let place = format!("(request {name}, limit {limit} px) as it opens");
        let (window, prompt_view) = match open_armed(&display, &name, limit) {
            Ok(opened) => opened,
            Err(error) => {
                failures.push(error);
                continue;
            }
        };
        if !prompt_view.must_read_to_end() {
            continue;
        }
        checked.push(name.clone());
        let scrolled = window.get_upper_scrolled();
        if scrolled.abs() > 0.5 {
            failures.push(format!(
                "{place}: expected the region above the buttons at its top | received: \
                 scrolled {scrolled} px down"
            ));
        }
        let enabled = window.get_approve_enabled();
        let hidden_list = ["reload-loosen.json", "forwarded-login-long-host.json"];
        if enabled && (!window.get_list_end_on_screen() || hidden_list.contains(&name.as_str())) {
            failures.push(format!(
                "{place}: expected the approve button off before the list is read | received: on"
            ));
        }
        if window.get_upper_scrolls() && prompt_view.starts_on_deny() {
            let (on_deny, on_list) = (window.get_deny_focused(), window.get_list_focused());
            let (shown, expected) = (window.get_keys_line_text(), prompt_view.keyboard_hint(false));
            if !on_deny || on_list || shown != expected {
                failures.push(format!(
                    "{place}: expected the keyboard on deny and the line {expected:?} | \
                     received: on deny {on_deny}, on the list {on_list}, line {shown:?}"
                ));
            }
        }
        for message in display.take_log() {
            failures.push(format!("{place}: expected Slint to log nothing | received: {message}"));
        }
    }
    for expected in ["reload-loosen.json", "forwarded-login-long-host.json"] {
        if !checked.iter().any(|name| name == expected) {
            failures.push(format!(
                "(caution requests): expected {expected} among them | received: {checked:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// On a screen of common size, a caution request without a password field whose list
/// scrolls in its own box still starts with the keyboard on the list, as before issue 67.
#[test]
fn a_long_caution_list_takes_the_keyboard_on_a_normal_screen() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limit = view::dialog_height_limit(None);
    let place = format!("(request {LONG_LIST_REQUEST}, limit {limit} px) as it opens");
    let (window, prompt_view) =
        open_armed(&display, LONG_LIST_REQUEST, limit).unwrap_or_else(|error| panic!("{error}"));
    let (on_list, region_scrolls) = (window.get_list_focused(), window.get_upper_scrolls());
    let (shown, expected) = (window.get_keys_line_text(), prompt_view.keyboard_hint(true));
    assert!(
        on_list && !region_scrolls && shown == expected,
        "{place}: expected the keyboard on the list, the region still and the line \
         {expected:?} | received: on the list {on_list}, region scrolls {region_scrolls}, \
         line {shown:?}"
    );
}

/// An unlock with Windows Hello opens on it: the password field gives way to the waiting
/// line and the "Use master password" button, which has the keyboard, and Enter on it
/// brings the field back. Unlock stays off while Windows Hello is up.
#[test]
fn an_unlock_with_windows_hello_opens_on_it_and_enter_falls_back_to_the_password() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let (window, prompt_view) = open_armed(&display, name, view::dialog_height_limit(None))
        .unwrap_or_else(|error| panic!("{error}"));
    let place = format!("(request {name})");
    let opened = (
        window.get_hello_waiting(),
        window.get_secret_entry_shown(),
        window.get_approve_enabled(),
        window.get_hello_status().to_string(),
        window.get_keys_line_text().to_string(),
    );
    let expected =
        (true, false, false, quick_unlock::WAITING.to_owned(), prompt_view.hello_keyboard_hint());
    assert_eq!(opened, expected, "{place} as it opens: (waiting, field, unlock, status, line)");

    window.on_use_password({
        let window = window.as_weak();
        let keys_hint = prompt_view.keyboard_hint(false);
        move || {
            if let Some(window) = window.upgrade() {
                window.set_hello_waiting(false);
                window.set_keys_hint(keys_hint.as_str().into());
            }
        }
    });
    press(&window, slint::platform::Key::Return).unwrap_or_else(|error| panic!("{error}"));
    redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    let after = (window.get_hello_waiting(), window.get_secret_entry_shown());
    assert_eq!(after, (false, true), "{place} after Enter: expected the password field back");
    let logged = display.take_log();
    assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
}

/// Turning quick unlock on opens on the password field, with the warning, and no
/// Windows Hello line until the password is typed.
#[test]
fn turning_quick_unlock_on_opens_on_the_password_field() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-enable-quick-unlock.json";
    let (window, prompt_view) = open_armed(&display, name, view::dialog_height_limit(None))
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(!prompt_view.offers_hello);
    assert!(!prompt_view.opens_on_hello(true) && !prompt_view.offers_hello_button(false));
    let state = (
        window.get_hello_waiting(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
    );
    assert_eq!(
        state,
        (false, true, false),
        "(request {name}): (waiting, field, button) as it opens"
    );
    assert!(
        window.get_warning().contains("Windows PIN also unlocks the vault"),
        "(request {name}): expected the warning | received: {}",
        window.get_warning()
    );
}

/// Waits up to five seconds for `condition`, which a Windows Hello thread makes true.
fn wait_for(condition: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        if Instant::now() > deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
    true
}

/// A moment at which the hold of a window shown then is over.
fn hold_over() -> Instant {
    Instant::now().checked_sub(grace::HOLD).unwrap_or_else(Instant::now)
}

/// The dialog for the example `name`, opened active or not, connected to its window, with
/// `hello` as Windows Hello and its hold starting at `shown_at`, past its first turn of the
/// event loop. Answers are dropped.
fn open_dialog(
    display: &HeadlessDisplay,
    name: &str,
    opened_active: bool,
    hello: &FakeHello,
    shown_at: Instant,
) -> (PromptWindow, PromptView, Arc<Dialog>) {
    let (window, prompt_view, request) =
        open_armed_as(display, name, view::dialog_height_limit(None), opened_active)
            .unwrap_or_else(|error| panic!("{error}"));
    let dialog = Dialog::new(
        &window,
        &request,
        &prompt_view,
        Session::new(&request, Box::new(io::sink()), true),
        Arc::new(hello.clone()),
        shown_at,
        opened_active,
    );
    connect(&window, &dialog);
    dialog.opened();
    (window, prompt_view, dialog)
}

/// The credential of the example `name`'s check.
fn credential_of(name: &str) -> String {
    let request = example_request(name).unwrap_or_else(|error| panic!("{error}"));
    request.quick_unlock.map(|check| check.credential).unwrap_or_default()
}

/// An unlock whose dialog opened inactive does not start Windows Hello: with face
/// recognition that would unlock with no deliberate act. It opens on the password field
/// with a "Use Windows Hello" button, held like the approving buttons; pressing it shows
/// the waiting line and starts the check.
#[test]
fn an_unlock_opened_inactive_starts_windows_hello_only_from_its_button() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let place = format!("(request {name}, opened inactive)");
    let hello = FakeHello::with_key(&credential_of(name));

    // Pressed during the hold: the window disables the button, and a press that gets past
    // it is dropped.
    let (window, prompt_view, _held) = open_dialog(&display, name, false, &hello, Instant::now());
    window.set_armed(false);
    assert!(!window.get_hello_offer_enabled(), "{place} during the hold: expected the button off");
    window.invoke_use_hello();
    let state = (window.get_hello_waiting(), window.get_hello_offer_shown(), hello.counts());
    assert_eq!(
        state,
        (false, true, (0, 0)),
        "{place} pressed during the hold: (waiting, button, (signatures, keys made))"
    );

    let (window, prompt_view_armed, _dialog) =
        open_dialog(&display, name, false, &hello, hold_over());
    assert_eq!(prompt_view, prompt_view_armed);
    let opened = (
        window.get_hello_waiting(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
        window.get_hello_offer_enabled(),
        window.get_keys_line_text().to_string(),
    );
    let expected = (false, true, true, true, prompt_view.keyboard_hint(false));
    assert_eq!(opened, expected, "{place} as it opens: (waiting, field, button, button on, line)");
    // A check starts on the window's first turn, which `open_dialog` ran: its thread asks
    // for a signature within milliseconds.
    thread::sleep(Duration::from_millis(100));
    assert_eq!(hello.counts(), (0, 0), "{place} as it opens: expected no signature asked for");

    window.invoke_use_hello();
    redraw(&display, &window).unwrap_or_else(|error| panic!("{error}"));
    let pressed = (
        window.get_hello_waiting(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
        window.get_keys_line_text().to_string(),
    );
    let expected = (true, false, false, prompt_view.hello_keyboard_hint());
    assert_eq!(pressed, expected, "{place} after the button: (waiting, field, button, line)");
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "{place} after the button: expected one signature asked for | received: {:?}",
        hello.counts()
    );
    let logged = display.take_log();
    assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
}

/// An unlock whose dialog opened active starts Windows Hello on its first turn, and offers
/// no button for it.
#[test]
fn an_unlock_opened_active_starts_windows_hello_at_once() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let hello = FakeHello::with_key(&credential_of(name));
    let (window, _, _dialog) = open_dialog(&display, name, true, &hello, Instant::now());
    let opened = (window.get_hello_waiting(), window.get_hello_offer_shown());
    assert_eq!(opened, (true, false), "(request {name}, opened active): (waiting, button)");
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "(request {name}, opened active): expected one signature asked for | received: {:?}",
        hello.counts()
    );
}

/// The notice of the example that carries one.
const EXPIRED_NOTICE: &str =
    "Quick unlock turned off after 14 days. Turn it on again once unlocked.";

/// The notice about quick unlock shows above the password field of an unlock, with or
/// without a check, and the agent's first message back replaces it for good.
#[test]
fn the_quick_unlock_notice_shows_until_the_agent_says_something_newer() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-unlock-quick-unlock-expired.json";
    let place = format!("(request {name})");
    let hello = FakeHello::new();
    let (window, _, dialog) = open_dialog(&display, name, true, &hello, hold_over());
    let opened = (
        window.get_notice_shown(),
        window.get_quick_unlock_notice().to_string(),
        window.get_secret_entry_shown(),
        window.get_hello_offer_shown(),
    );
    let expected = (true, EXPIRED_NOTICE.to_owned(), true, false);
    assert_eq!(opened, expected, "{place} as it opens: (notice, its text, field, button)");

    dialog.approve(&SharedString::from("wrong"), false);
    assert!(window.get_notice_shown(), "{place} while checked: expected the notice still up");
    dialog.verdict(Verdict::Rejected { message: "Wrong master password. Try again.".into() });
    let refused = (window.get_notice_shown(), window.get_error().to_string());
    let expected = (false, "Wrong master password. Try again.".to_owned());
    assert_eq!(refused, expected, "{place} after a refusal: (notice, error line)");
    dialog.approve(&SharedString::from("right"), false);
    assert!(!window.get_notice_shown(), "{place} checked again: expected the notice gone");

    // The same line over Windows Hello, opened active and inactive.
    let with_check = "vault-quick-unlock.json";
    let mut request = example_request(with_check).unwrap_or_else(|error| panic!("{error}"));
    request.quick_unlock_notice = Some(EXPIRED_NOTICE.to_owned());
    for opened_active in [true, false] {
        let place = format!("(request {with_check} with a notice, opened active {opened_active})");
        display.forget_windows();
        let window = PromptWindow::new().unwrap_or_else(|error| panic!("{place}: {error}"));
        let prompt_view = view::describe(&request);
        dress(&window, &prompt_view, view::dialog_height_limit(None), opened_active);
        window.show().unwrap_or_else(|error| panic!("{place}: {error}"));
        redraw(&display, &window).unwrap_or_else(|error| panic!("{place}: {error}"));
        let shown = (
            window.get_notice_shown(),
            window.get_hello_waiting(),
            window.get_secret_entry_shown(),
        );
        let expected = (true, opened_active, !opened_active);
        assert_eq!(shown, expected, "{place}: (notice, waiting, field)");
    }
    let logged = display.take_log();
    assert!(logged.is_empty(), "{place}: expected Slint to log nothing | received: {logged:?}");
}

/// One way a dialog ends, given its window and itself.
type Ending = fn(&PromptWindow, &Dialog);

/// Windows Hello does not outlive the dialog: the deadline, a verdict that finishes it and
/// closing the window each cancel a check that is still waiting, so its prompt closes.
#[test]
fn ending_the_dialog_cancels_a_running_windows_hello_check() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let endings: [(&str, Ending); 3] = [
        ("the deadline", |_, dialog| dialog.end()),
        ("a verdict that finishes it", |_, dialog| dialog.verdict(Verdict::Cancelled)),
        ("closing the window", |window, _| {
            let close = slint::platform::WindowEvent::CloseRequested;
            window.window().dispatch_event_with_result(close).unwrap_or_else(|error| {
                panic!("(close): expected it delivered | received: {error}")
            });
        }),
    ];
    let mut failures = Vec::new();
    for (ending, end) in endings {
        let place = format!("(request {name}, ended by {ending})");
        let hello = FakeHello::with_key(&credential_of(name));
        hello.hold_signatures();
        let (window, _, dialog) = open_dialog(&display, name, true, &hello, hold_over());
        if !wait_for(|| hello.counts() == (1, 0)) {
            failures.push(format!(
                "{place}: expected the check waiting on one signature | received: {:?}",
                hello.counts()
            ));
            continue;
        }
        end(&window, &dialog);
        if !wait_for(|| hello.cancelled_while_held() == 1) {
            failures.push(format!(
                "{place}: expected the waiting signature cancelled | received: still waiting"
            ));
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// The examples that carry a working directory, which the folder tests walk.
const FOLDER_REQUESTS: [&str; 4] = [
    "git-signature-confirm.json",
    "git-signature-windows-folder.json",
    "git-signature-long-folder.json",
    "git-signature-wide-folder.json",
];

/// The natural height of the dialog for `request` at `height_limit`, and whether its list
/// lines were all drawn, from a window opened as the dialog opens it.
fn natural_height_of(
    display: &HeadlessDisplay,
    request: &PromptRequest,
    height_limit: f32,
) -> Result<f32, String> {
    display.forget_windows();
    let window = PromptWindow::new()
        .map_err(|error| format!("expected the window to open | received: {error}"))?;
    // No home folder: the line reads the same on every machine that runs the tests.
    let prompt_view = view::describe_for_home(request, None);
    dress(&window, &prompt_view, height_limit, true);
    window.show().map_err(|error| format!("expected the window shown | received: {error}"))?;
    window.invoke_report_list();
    redraw(display, &window)?;
    Ok(window.get_natural_height())
}

/// A folder takes one line of the list when short and at most two however long or wide: the
/// text is cut in its middle to a fixed number of columns, so a path of any length or of
/// wide characters cannot push the buttons down. Checked at the default height limit and at
/// the two small-screen limits, down to the 320 px floor, where these dialogs are still
/// shorter than their limit and so show how many lines the folder took.
#[test]
fn a_long_or_wide_folder_takes_at_most_one_line_more_than_a_short_one() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    let load = |name: &str| {
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("requests").join(name);
        read_request(Some(&file)).unwrap_or_else(|error| panic!("({name}): {error}"))
    };
    let with_folder = |name: &str, folder: Option<&str>| {
        let mut request = load(name);
        if let Some(process) = request.process.as_mut() {
            process.working_directory = folder.map(str::to_owned);
        }
        request
    };
    let height = |request: &PromptRequest, limit: f32| {
        natural_height_of(&display, request, limit).unwrap_or_else(|error| panic!("{error}"))
    };
    let huge_narrow = format!("/srv/{}", "x/".repeat(4000));
    let huge_wide = format!("/srv/{}", "\u{65e5}".repeat(4000));
    for name in ["git-signature-long-folder.json", "git-signature-wide-folder.json"] {
        let folder = load(name).process.and_then(|process| process.working_directory);
        let folder = folder.unwrap_or_default();
        assert!(
            folder.chars().count() > 40,
            "({name}): expected a path far longer than a short one | received: {folder:?}"
        );
        for limit in limits {
            let place = format!("(request {name}, limit {limit} px)");
            let without = height(&with_folder(name, None), limit);
            let short = height(&with_folder(name, Some("/srv/app")), limit);
            assert!(
                short > without + 4.0,
                "{place}: expected the list to grow by a line | received: {without} px \
                 without, {short} px with a short folder"
            );
            // One more line of the list is about 17 px. The heights are not compared with a
            // fixed number: how many lines a text wraps to depends on the machine's font.
            for (what, text) in [
                ("the fixture", folder.as_str()),
                ("8000 narrow characters", huge_narrow.as_str()),
                ("4000 wide characters", huge_wide.as_str()),
            ] {
                let tall = height(&with_folder(name, Some(text)), limit);
                assert!(
                    tall >= short && tall - short < 24.0,
                    "{place}: expected {what} to take at most one line more than a short \
                     folder | received: {short} px short, {tall} px long"
                );
            }
        }
    }
    let log = display.take_log();
    assert!(log.is_empty(), "(folder line): expected Slint to log nothing | received: {log:?}");
}

/// Every example with a folder opens at each height limit with the folder in its list and
/// the buttons inside the window, down to the 320 px floor.
#[test]
fn the_folder_line_is_in_the_list_at_every_height_limit() {
    use slint::Model;

    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let limits = [
        view::dialog_height_limit(None),
        view::dialog_height_limit(Some(SMALL_SCREEN_WORK_AREA)),
        view::dialog_height_limit(Some(0.0)),
    ];
    let mut failures = Vec::new();
    for name in FOLDER_REQUESTS {
        for limit in limits {
            let place = format!("(request {name}, limit {limit} px)");
            match open_armed(&display, name, limit) {
                Ok((window, prompt_view)) => {
                    let has_folder =
                        prompt_view.facts.iter().any(|fact| fact.label == "Working in");
                    if !has_folder {
                        failures.push(format!(
                            "{place}: expected a Working in line | received: {:?}",
                            prompt_view.facts
                        ));
                    }
                    let shown: Vec<String> =
                        window.get_facts().iter().map(|fact| fact.label.to_string()).collect();
                    if shown.iter().filter(|label| *label == "Working in").count() != 1 {
                        failures.push(format!(
                            "{place}: expected one Working in line in the window | received: {shown:?}"
                        ));
                    }
                    let (bottom, height) =
                        (window.get_controls_bottom(), window.get_natural_height());
                    if bottom > height + 0.5 {
                        failures.push(format!(
                            "{place}: expected the buttons inside the window height {height} px | \
                             received: they end at {bottom} px"
                        ));
                    }
                }
                Err(error) => failures.push(error),
            }
            for message in display.take_log() {
                failures
                    .push(format!("{place}: expected Slint to log nothing | received: {message}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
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
