// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog while Windows Hello is up, with no display: the strip's layout for each action
//! and at both ends of its width, where it is placed, that it keeps itself from taking the
//! keyboard, and that the dialog comes back whatever Windows Hello answers. A refusal made
//! while the strip shows still wins; `a_refusal_while_windows_hello_is_up_wins_over_its_answer`
//! in the parent module covers its three ways, with the strip up on its fake desktop.

use chaveiro_platform::screen::{Monitor, ScreenRect};
use chaveiro_prompt::banner::MAX_COLUMNS;
use chaveiro_prompt_proto::{Action, Origin};
use slint::{LogicalPosition, PhysicalPosition};

use super::banner_window::fake::{self, FakeDesktop};
use super::*;

/// What a strip measures once drawn.
#[derive(Debug)]
struct Strip {
    width: f32,
    height: f32,
    /// The line shows whole.
    fits: bool,
    /// How far the controls reach past the width.
    overflow: f32,
}

/// Draws a strip that says `text` and measures it. Slint logs nothing while it does.
fn measure_strip(display: &HeadlessDisplay, text: &str) -> Result<Strip, String> {
    display.forget_windows();
    let window = PromptWindow::new()
        .map_err(|error| format!("(strip): expected the window to open | received: {error}"))?;
    window.set_banner_text(text.into());
    window.set_banner_shown(true);
    window.show().map_err(|error| format!("(strip): expected it shown | received: {error}"))?;
    redraw(display, &window)?;
    if let Some(message) = display.take_log().first() {
        return Err(format!(
            "(strip {text:?}): expected Slint to log nothing | received: {message}"
        ));
    }
    Ok(Strip {
        width: window.get_natural_width(),
        height: window.get_natural_height(),
        fits: window.get_banner_text_fits(),
        overflow: window.get_banner_overflow(),
    })
}

/// The example `name` with the program that asked renamed to `program`.
fn request_from(name: &str, program: &str) -> PromptRequest {
    let mut request = example_request(name).unwrap_or_else(|error| panic!("{error}"));
    if let Some(process) = request.process.as_mut() {
        process.name = program.to_owned();
    }
    request
}

/// Each action Windows Hello can approve, as a request and the mode of its check, with the
/// program named `program`.
fn requests_of_every_action(program: &str) -> Vec<(&'static str, PromptRequest, QuickUnlockMode)> {
    let login = |host: Option<&str>| {
        let mut request = request_from("git-signature-vault-quick-unlock.json", program);
        request.action = Action::SshLogin {
            user: "git".into(),
            host: host.map(str::to_owned),
            host_key_fingerprint: None,
        };
        request
    };
    let unlock = QuickUnlockMode::Unlock;
    vec![
        ("unlock", request_from("vault-quick-unlock.json", program), unlock),
        (
            "turning quick unlock on",
            request_from("vault-enable-quick-unlock.json", program),
            QuickUnlockMode::Enrol,
        ),
        ("git signature", request_from("git-signature-vault-quick-unlock.json", program), unlock),
        ("SSH login to a host", login(Some("github.com")), unlock),
        ("SSH login to no known host", login(None), unlock),
        (
            "SSH login to a long host",
            login(Some("a-host-with-a-very-long-name.in.some.cluster.example.com")),
            unlock,
        ),
        ("forwarded login", request_from("forwarded-login-long-host.json", program), unlock),
    ]
}

/// The strip for every action fits its line in one row at the width it takes, with a short
/// program name and with a long one, and the long line of the longest request takes the
/// widest strip without cutting a letter. Never wider than the widest, never narrower than
/// the narrowest.
#[test]
fn the_strip_shows_its_whole_line_for_every_action_within_its_widths() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let long = "a-very-long-program-name-that-keeps-going-and-going.exe";
    let mut failures = Vec::new();
    let mut widths = Vec::new();
    for program in ["ssh-keygen.exe", long] {
        for (action, request, mode) in requests_of_every_action(program) {
            let text = banner_words::text(&request, mode);
            let place = format!("({action}, program {program:?}, line {text:?})");
            match measure_strip(&display, &text) {
                Ok(strip) => {
                    widths.push(strip.width);
                    if !(strip.fits && strip.overflow <= 0.5 && strip.height == 48.0) {
                        failures.push(format!(
                            "{place}: expected the line whole, in a row 48 px high, the controls \
                             inside the strip | received: {strip:?}"
                        ));
                    }
                }
                Err(error) => failures.push(format!("{place}: {error}")),
            }
        }
    }
    let (least, most) = (
        widths.iter().copied().fold(f32::MAX, f32::min),
        widths.iter().copied().fold(0.0_f32, f32::max),
    );
    if least < 420.0 || most > 960.0 {
        failures.push(format!(
            "(strip widths {widths:?}): expected them in 420..=960 px | received: {least} to {most}"
        ));
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// A short line takes the narrowest strip, which holds the button and the line; the widest
/// line the host cuts to fits the widest strip; and letters wider than the host counted
/// are cut by the strip itself, never by running past it.
#[test]
fn the_strip_has_a_narrowest_and_a_widest_width() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let short = measure_strip(&display, "chaveiro").unwrap_or_else(|error| panic!("{error}"));
    assert!(
        (short.width - 420.0).abs() < 0.5 && short.fits,
        "(strip of one word): expected the narrowest width, 420 px, with the line whole | \
         received: {short:?}"
    );
    // A line of the widest columns, of ordinary letters: the widest the host lets through.
    let ordinary = "abcdefghijklmnopqrstuvwxyz".repeat(5)[..MAX_COLUMNS].to_owned();
    let widest = measure_strip(&display, &ordinary).unwrap_or_else(|error| panic!("{error}"));
    assert!(
        widest.fits && widest.width <= 960.0 && widest.overflow <= 0.5,
        "(strip of {MAX_COLUMNS} ordinary letters): expected the line whole within 960 px | \
         received: {widest:?}"
    );
    // The widest letters in as many columns: more than the widest strip holds.
    let wide = "W".repeat(MAX_COLUMNS);
    let cut = measure_strip(&display, &wide).unwrap_or_else(|error| panic!("{error}"));
    assert!(
        (cut.width - 960.0).abs() < 0.5 && !cut.fits && cut.overflow <= 0.5,
        "(strip of {MAX_COLUMNS} capital W): expected the widest strip, 960 px, with the line cut \
         inside it | received: {cut:?}"
    );
}

/// The dialog open on the waiting line, on `desktop`, and what the test needs of it.
fn open_waiting_on(
    display: &HeadlessDisplay,
    name: &str,
    desktop: FakeDesktop,
) -> (OpenDialog, FakeHello) {
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog_on(display, name, true, &hello, hold_over(), desktop);
    assert!(
        wait_for(|| hello.counts() == (1, 0)),
        "(request {name}): expected the check waiting on one signature | received: {:?}",
        hello.counts()
    );
    (opened, hello)
}

/// Where a banner of `width` logical pixels goes on `monitor`: the top center of its work
/// area, 8 logical pixels down.
fn expected_place(monitor: &Monitor, width: f32) -> PhysicalPosition {
    let scale = monitor.work.scale;
    let left = ((monitor.work.width as f32 - width * scale) / 2.0).max(0.0).round() as i32;
    PhysicalPosition::new(monitor.work.x + left, monitor.work.y + (8.0 * scale).round() as i32)
}

/// While Windows Hello is up the one window is a strip with the request's words at the top
/// center of its monitor, and the system is told not to activate it.
#[test]
fn the_dialog_becomes_a_strip_at_the_top_of_its_monitor_while_windows_hello_is_up() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "git-signature-vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    let before = {
        // A key's dialog starts Windows Hello from a button, not as it opens.
        let hello = FakeHello::with_key(&credential_of(name));
        hello.hold_signatures();
        let opened = open_dialog_on(&display, name, true, &hello, hold_over(), desktop.clone());
        opened.window.invoke_use_hello();
        assert!(
            wait_for(|| hello.counts() == (1, 0)),
            "(request {name}): expected a signature asked"
        );
        let state = desktop.state();
        let monitor = state.monitors[0];
        let words = banner_words::text(
            &example_request(name).unwrap_or_else(|e| panic!("{e}")),
            QuickUnlockMode::Unlock,
        );
        let width = opened.window.get_banner_width();
        let shown = (
            opened.window.get_banner_shown(),
            opened.window.get_banner_text().to_string(),
            opened.window.get_natural_height(),
            state.position,
            state.no_activate,
        );
        let expected = (true, words, 48.0, expected_place(&monitor, width), true);
        assert_eq!(
            shown, expected,
            "(request {name} while Windows Hello is up): expected (strip, its line, height, \
             position, not activating) = {expected:?} | received: {shown:?}"
        );
        state.position
    };
    assert_ne!(
        before,
        PhysicalPosition::new(700, 300),
        "(request {name}): expected the strip away from where the dialog was"
    );
}

/// The strip goes where Windows Hello's prompt is: its monitor, with that monitor's scale,
/// even when the dialog was on another.
#[test]
fn the_strip_follows_the_prompt_to_its_monitor() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    let second = fake::monitor(1920, 0, 2560, 1440, 1.5);
    {
        let mut state = desktop.state();
        state.monitors.push(second);
        state.prompt = Some(ScreenRect { x: 2500, y: 500, width: 600, height: 400 });
    }
    let (opened, _hello) = open_waiting_on(&display, name, desktop.clone());
    let width = opened.window.get_banner_width();
    let (position, monitor) = (desktop.state().position, second);
    assert_eq!(
        position,
        expected_place(&monitor, width),
        "(prompt on the second monitor at 150 %): expected the strip at its top center | \
         received: {position:?}"
    );
}

/// Windows Hello's prompt opens a moment after the strip does: the strip then moves to the
/// prompt's monitor once, keeps the system's mark on itself while it looks, and stops looking.
#[test]
fn the_strip_moves_to_a_prompt_that_shows_up_on_another_monitor_and_keeps_its_mark() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    let second = fake::monitor(-2560, 0, 2560, 1440, 1.0);
    desktop.state().monitors.push(second);
    let (opened, _hello) = open_waiting_on(&display, name, desktop.clone());
    let width = opened.window.get_banner_width();
    let first_place = desktop.state().position;
    let first = desktop.state().monitors[0];
    assert_eq!(
        first_place,
        expected_place(&first, width),
        "(no prompt yet): expected the strip on the dialog's monitor"
    );

    // The system took the mark off when the frame went: the next look puts it back.
    desktop.state().no_activate = false;
    let start = Instant::now();
    let again = opened.dialog.banner.follow(&opened.window, start);
    assert!(
        desktop.state().no_activate && again == Follow::Again,
        "(look with no prompt): expected the mark back and another look | received: marked \
         {}, {again:?}",
        desktop.state().no_activate
    );

    // The prompt opens on the monitor to the left, where the negative origin is.
    desktop.state().prompt = Some(ScreenRect { x: -1800, y: 300, width: 600, height: 400 });
    let moved = opened.dialog.banner.follow(&opened.window, start + Duration::from_millis(300));
    let place = desktop.state().position;
    assert_eq!(
        (place, moved),
        (expected_place(&second, width), Follow::Again),
        "(prompt on the monitor left of the first): expected the strip at its top center and one \
         more look | received: {place:?}, {moved:?}"
    );
    let moves = desktop.state().moves.len();
    let settled = opened.dialog.banner.follow(&opened.window, start + Duration::from_secs(2));
    assert_eq!(
        (desktop.state().moves.len(), settled),
        (moves, Follow::Done),
        "(a second after the prompt was found): expected no more moves and no more looks | \
         received: {} moves, {settled:?}",
        desktop.state().moves.len()
    );
}

/// A prompt that never shows is looked for a while, then left alone.
#[test]
fn the_strip_stops_looking_for_a_prompt_that_never_shows() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let (opened, _hello) =
        open_waiting_on(&display, "vault-quick-unlock.json", FakeDesktop::default());
    let start = Instant::now();
    let looks = [
        (Duration::from_secs(1), Follow::Again),
        (Duration::from_secs(9), Follow::Again),
        (Duration::from_secs(11), Follow::Done),
    ];
    for (after, expected) in looks {
        let said = opened.dialog.banner.follow(&opened.window, start + after);
        assert_eq!(
            said, expected,
            "(look {after:?} after the strip, no prompt): expected {expected:?} | received: {said:?}"
        );
    }
}

/// What Windows Hello can answer.
fn outcomes() -> Vec<(&'static str, Result<(), HelloError>)> {
    let reason = || "the system said no".to_owned();
    vec![
        ("approved", Ok(())),
        ("cancelled", Err(HelloError::Cancelled)),
        ("password preferred", Err(HelloError::PrefersPassword)),
        ("credential gone", Err(HelloError::NotFound)),
        ("unavailable", Err(HelloError::Unavailable { reason: reason() })),
        ("failed", Err(HelloError::Failed { reason: reason() })),
    ]
}

/// Whatever Windows Hello answers, the window gets its frame, its size and its place back,
/// the system's mark off it, and the keyboard if the dialog had it. The dialog stays in each
/// case: even an approval waits for the daemon's word, with a password field or without.
#[test]
fn the_dialog_comes_back_for_every_windows_hello_answer() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let mut failures = Vec::new();
    for (outcome, answer) in outcomes() {
        for had_keyboard in [true, false] {
            let place = format!("({outcome}, keyboard before: {had_keyboard})");
            let desktop = FakeDesktop::default();
            desktop.state().keyboard = had_keyboard;
            let (opened, hello) = open_waiting_on(&display, name, desktop.clone());
            let strip = opened.window.get_banner_shown();
            hello.answer_held(answer.clone());
            let ran = opened.events.run_when_queued();
            let state = desktop.state();
            let (visible, banner) =
                (opened.window.window().is_visible(), opened.window.get_banner_shown());
            let restored = (
                (strip, ran, visible, banner),
                state.position,
                state.no_activate,
                state.keyboard_taken,
                opened.window.get_natural_width(),
            );
            let expected = (
                (true, 1, true, false),
                PhysicalPosition::new(700, 300),
                false,
                usize::from(had_keyboard),
                460.0,
            );
            if restored != expected {
                failures.push(format!(
                    "{place}: expected ((strip, results run, visible, strip after), position, \
                     marked, keyboard taken, width) = {expected:?} | received: {restored:?}"
                ));
            }
            if opened.dialog.banner.is_shown() {
                failures.push(format!("{place}: expected the banner done | received: still shown"));
            }
        }
    }
    let logged = display.take_log();
    assert!(
        logged.is_empty(),
        "(request {name}): expected Slint to log nothing | received: {logged:?}"
    );
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// Turning quick unlock on goes through the same strip, with its own words, and comes back.
#[test]
fn turning_quick_unlock_on_shows_its_strip_and_gets_the_dialog_back() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-enable-quick-unlock.json";
    let desktop = FakeDesktop::default();
    let hello = FakeHello::with_key(&credential_of(name));
    hello.hold_signatures();
    let opened = open_dialog_on(&display, name, true, &hello, hold_over(), desktop.clone());
    opened.dialog.approve(&SharedString::from("open sesame"), false);
    assert!(wait_for(|| hello.counts() == (1, 0)), "(request {name}): expected a signature asked");
    let line = opened.window.get_banner_text().to_string();
    assert!(
        line.contains("turns on quick unlock") && line.ends_with("Cancel it to go back"),
        "(request {name}): expected the strip to say it turns quick unlock on and how to go back \
         | received: {line:?}"
    );
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    let state = (opened.window.get_banner_shown(), desktop.state().position);
    assert_eq!(
        state,
        (false, PhysicalPosition::new(700, 300)),
        "(request {name}, Windows Hello cancelled): expected (strip, position) back | \
         received: {state:?}"
    );
}

/// A refusal made while the strip shows is kept: the strip says so, the button stays, and
/// the window ends with the refusal when Windows Hello returns, whatever it answers.
#[test]
fn a_refusal_made_on_the_strip_wins_and_the_strip_says_so() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let mut failures = Vec::new();
    for (attempt, refuse) in refusals() {
        for (outcome, answer) in outcomes() {
            let place = format!("({attempt} on the strip, then Windows Hello: {outcome})");
            let desktop = FakeDesktop::default();
            let (opened, hello) = open_waiting_on(&display, name, desktop.clone());
            refuse(&opened);
            let kept = (
                opened.window.get_banner_shown(),
                opened.window.get_banner_text().to_string(),
                opened.window.get_banner_deny_enabled(),
                decisions_sent(&opened).0.len(),
            );
            let expected = (true, quick_unlock::REFUSED_WAITING.to_owned(), true, 0);
            if kept != expected {
                failures.push(format!(
                    "{place}: expected (strip, its line, deny enabled, answers) = {expected:?} | \
                     received: {kept:?}"
                ));
            }
            hello.answer_held(answer);
            opened.events.run_when_queued();
            let ended = (decisions_sent(&opened), opened.window.window().is_visible());
            let expected = ((vec![Decision::Deny], false), false);
            if ended != expected {
                failures.push(format!(
                    "{place}: expected ((decisions, a check sent), visible) = {expected:?} | \
                     received: {ended:?}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

/// A click on the strip's deny button reaches it: where the button is drawn, a press and a
/// release refuse. The strip takes no keyboard, so this is the user's way to refuse with
/// the mouse while Windows Hello has the keys.
#[test]
fn a_click_on_the_strips_deny_button_refuses() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let (opened, _hello) = open_waiting_on(&display, name, FakeDesktop::default());
    redraw(&display, &opened.window).unwrap_or_else(|error| panic!("{error}"));
    let width = opened.window.get_natural_width();
    // Inside the button: 8 px of padding and half the 120 px button from the right edge,
    // halfway down the 48 px strip.
    let at = LogicalPosition::new(width - 8.0 - 60.0, 24.0);
    for event in [
        slint::platform::WindowEvent::PointerMoved { position: at },
        slint::platform::WindowEvent::PointerPressed {
            position: at,
            button: slint::platform::PointerEventButton::Left,
        },
        slint::platform::WindowEvent::PointerReleased {
            position: at,
            button: slint::platform::PointerEventButton::Left,
        },
    ] {
        opened.window.window().dispatch_event(event);
    }
    let line = opened.window.get_banner_text().to_string();
    assert_eq!(
        line,
        quick_unlock::REFUSED_WAITING,
        "(click at {at:?} on a strip {width} px wide): expected the refusal kept and said | \
         received: {line:?}"
    );
}

/// Off Windows, or wherever the desktop shows no banner, the dialog stays as it is: no
/// strip, no move, no mark, and a refusal while Windows Hello is up still waits.
#[test]
fn without_a_desktop_that_shows_banners_the_dialog_stays_as_it_is() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let name = "vault-quick-unlock.json";
    let desktop = FakeDesktop::default();
    desktop.state().shows_banner = false;
    let (opened, hello) = open_waiting_on(&display, name, desktop.clone());
    opened.window.invoke_deny();
    let state = desktop.state();
    let seen = (
        opened.window.get_banner_shown(),
        opened.window.get_natural_width(),
        state.moves.len(),
        state.no_activate_asks.len(),
        opened.window.get_hello_cancel_hint().to_string(),
    );
    let expected = (false, 460.0, 0, 0, quick_unlock::REFUSED_WAITING.to_owned());
    assert_eq!(
        seen, expected,
        "(request {name}, no banners on this desktop): expected (strip, width, moves, marks, \
         line) = {expected:?} | received: {seen:?}"
    );
    drop(state);
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    assert_eq!(
        decisions_sent(&opened).0,
        vec![Decision::Deny],
        "(request {name}, refused, then Windows Hello cancelled): expected the refusal sent"
    );
}

/// The request's origin and action choose the words, from the same request the dialog shows:
/// a forwarded login names the machine and not the local ssh.
#[test]
fn the_strip_names_the_machine_a_forwarded_login_comes_from() {
    let request = request_from("forwarded-login-long-host.json", "ssh.exe");
    let Origin::Forwarded { .. } = request.origin else {
        panic!(
            "(forwarded-login-long-host.json): expected a forwarded origin | received: {:?}",
            request.origin
        );
    };
    let line = banner_words::text(&request, QuickUnlockMode::Unlock);
    assert!(
        line.contains("forwarded from") && !line.contains("(ssh)"),
        "(forwarded login): expected the line to name where it came from, not the local ssh | \
         received: {line:?}"
    );
}

/// Taking the frame off makes the system keep the window's contents where they are, so the
/// window lands a title bar's height off its place: the strip's next look puts it back, and
/// leaves it alone once it is there.
#[test]
fn the_strip_goes_back_to_its_place_when_the_frame_going_off_shifted_it() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let desktop = FakeDesktop::default();
    let (opened, _hello) = open_waiting_on(&display, "vault-quick-unlock.json", desktop.clone());
    let wanted = desktop.state().position;
    desktop.state().position = PhysicalPosition::new(wanted.x + 8, wanted.y + 31);
    opened.dialog.banner.follow(&opened.window, Instant::now());
    let after_shift = desktop.state().position;
    assert_eq!(
        after_shift, wanted,
        "(strip shifted by the frame's size): expected the next look to put it back | \
         received: {after_shift:?}"
    );
    let moves = desktop.state().moves.len();
    opened.dialog.banner.follow(&opened.window, Instant::now());
    assert_eq!(
        desktop.state().moves.len(),
        moves,
        "(strip in its place): expected the next look to move nothing"
    );
}

/// The frame comes back after the window was moved to where the dialog was, which shifts it
/// the other way: the looks after the dialog came back put it right, a few times, then stop.
#[test]
fn the_dialog_goes_back_to_its_place_when_the_frame_coming_back_shifted_it() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let desktop = FakeDesktop::default();
    let (opened, hello) = open_waiting_on(&display, "vault-quick-unlock.json", desktop.clone());
    hello.answer_held(Err(HelloError::Cancelled));
    opened.events.run_when_queued();
    let place = PhysicalPosition::new(700, 300);
    assert_eq!(desktop.state().position, place, "(dialog back): expected its place at once");
    desktop.state().position = PhysicalPosition::new(692, 269);
    let banner = &opened.dialog.banner;
    let first = banner.settle(&opened.window, 4);
    assert_eq!(
        (desktop.state().position, first),
        (place, Follow::Again),
        "(dialog shifted by the returning frame, 4 looks left): expected it back and another \
         look | received: {:?}, {first:?}",
        desktop.state().position
    );
    let moves = desktop.state().moves.len();
    let last = banner.settle(&opened.window, 1);
    assert_eq!(
        (desktop.state().moves.len(), last),
        (moves, Follow::Done),
        "(dialog in its place, last look): expected nothing moved and no more looks | \
         received: {} moves, {last:?}",
        desktop.state().moves.len()
    );
    let after = banner.settle(&opened.window, 4);
    assert_eq!(after, Follow::Done, "(after the last look): expected nothing left to look at");
}
