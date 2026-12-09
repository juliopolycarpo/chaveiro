// SPDX-License-Identifier: GPL-3.0-or-later

//! Renders every screen of the window, on every fixture, at three widths, with no display.
//!
//! The window is built by [`assemble`], as `--fixture` builds it, over the fixture's
//! daemon. Its workers report to a channel the test drains on the window's thread, where
//! `slint::invoke_from_event_loop` would otherwise deliver them. Each screen is reached by
//! invoking the window's own callbacks, the ones its buttons call. A frame fails on a
//! panic, on anything Slint logs (binding loops among it), and on a blank frame.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};

use super::headless_display::HeadlessDisplay;
use super::*;

/// The narrowest the window goes, a middle width and a wide one.
const WIDTHS: [u32; 3] = [800, 1000, 1400];
/// The window's preferred height.
const HEIGHT: u32 = 680;
/// How long a screen may take to come up. The fixtures answer in under three seconds.
const PATIENCE: Duration = Duration::from_secs(10);

thread_local! {
    /// Where the walk is, as fixture, screen and width, to name it when Slint panics.
    static PLACE: RefCell<String> = const { RefCell::new(String::new()) };
}

fn enter(place: String) {
    PLACE.set(place);
}

/// One move through the window: a callback the window's controls call, and how to tell
/// it has taken effect.
#[derive(Clone, Copy)]
struct Step {
    screen: &'static str,
    act: fn(&Actions<'_>, &App<'_>),
    reached: fn(&App<'_>) -> bool,
    /// Off for the steps that only close what the previous one opened.
    render: bool,
}

const fn step(
    screen: &'static str,
    act: fn(&Actions<'_>, &App<'_>),
    reached: fn(&App<'_>) -> bool,
) -> Step {
    Step { screen, act, reached, render: true }
}

const fn close(
    screen: &'static str,
    act: fn(&Actions<'_>, &App<'_>),
    reached: fn(&App<'_>) -> bool,
) -> Step {
    Step { screen, act, reached, render: false }
}

fn nothing(_: &Actions<'_>, _: &App<'_>) {}

/// The visible row of the first login, or the first row.
fn first_login(app: &App<'_>) -> i32 {
    let rows = app.get_rows();
    let position = rows.iter().position(|row| row.kind == ui::Kind::Login).unwrap_or(0);
    count(position)
}

/// Every screen of an unlocked vault, in an order that a user could click through.
const UNLOCKED_WALK: &[Step] = &[
    step("vault list", nothing, |app| {
        app.get_screen() == ui::Screen::Unlocked && app.get_item_count() > 0
    }),
    step(
        "vault detail",
        |actions, app| actions.invoke_select_row(first_login(app)),
        |app| app.get_has_detail(),
    ),
    step(
        "new login form",
        |actions, _| actions.invoke_new_login(),
        |app| app.get_form_open() && !app.get_form_editing(),
    ),
    step(
        "generator",
        |actions, _| actions.invoke_form_toggle("generator".into(), 0, true),
        |app| app.get_generator_open(),
    ),
    close(
        "closing the login form",
        |actions, _| actions.invoke_form_cancel(),
        |app| !app.get_form_open(),
    ),
    step(
        "edit login form",
        |actions, _| actions.invoke_edit_login(),
        |app| app.get_form_open() && app.get_form_editing(),
    ),
    close(
        "closing the login form",
        |actions, _| actions.invoke_form_cancel(),
        |app| !app.get_form_open(),
    ),
    step(
        "ssh keys",
        |actions, _| actions.invoke_show_section(ui::Section::Keys),
        |app| app.get_section() == ui::Section::Keys && app.get_keys().row_count() > 0,
    ),
    step(
        "policy editor",
        |actions, _| actions.invoke_edit_policy(0),
        |app| app.get_editor_key() == 0,
    ),
    close(
        "closing the policy editor",
        |actions, _| actions.invoke_editor_cancel(),
        |app| app.get_editor_key() == -1,
    ),
    step("new key form", |actions, _| actions.invoke_new_key(), |app| app.get_newkey_open()),
    close(
        "closing the new key form",
        |actions, _| actions.invoke_newkey_cancel(),
        |app| !app.get_newkey_open(),
    ),
    step(
        "activity",
        |actions, _| actions.invoke_show_section(ui::Section::Activity),
        |app| {
            app.get_section() == ui::Section::Activity
                && app.get_activity_screen() == ui::ActivityScreen::List
        },
    ),
    step(
        "activity detail",
        |actions, _| actions.invoke_activity_click(0),
        |app| app.get_activity_detail_open(),
    ),
];

/// The screens an agent older than writes and policy edits still offers.
fn old_agent_walk() -> Vec<Step> {
    UNLOCKED_WALK
        .iter()
        .filter(|step| {
            matches!(
                step.screen,
                "vault list" | "vault detail" | "ssh keys" | "activity" | "activity detail"
            )
        })
        .copied()
        .collect()
}

/// The sections of a vault that is not open: its own screen, then the keys and the log.
fn closed_walk(screen: &'static str, landing: fn(&App<'_>) -> bool) -> Vec<Step> {
    vec![
        step(screen, nothing, landing),
        step(
            "ssh keys",
            |actions, _| actions.invoke_show_section(ui::Section::Keys),
            |app| app.get_section() == ui::Section::Keys,
        ),
        step(
            "activity",
            |actions, _| actions.invoke_show_section(ui::Section::Activity),
            |app| {
                app.get_section() == ui::Section::Activity
                    && app.get_activity_screen() != ui::ActivityScreen::Loading
            },
        ),
    ]
}

/// The walk for the fixture named `name`, or `None` for one this test does not know yet.
fn walk_for(name: &str) -> Option<Vec<Step>> {
    match name {
        "vault" | "large" | "policy-denied" | "sync-problem" | "write-denied" => {
            Some(UNLOCKED_WALK.to_vec())
        }
        "old-agent" => Some(old_agent_walk()),
        "locked" => Some(closed_walk("locked", |app| app.get_screen() == ui::Screen::Locked)),
        "logged-out" => {
            Some(closed_walk("logged out", |app| app.get_screen() == ui::Screen::LoggedOut))
        }
        "no-vault" => Some(closed_walk("no vault", |app| app.get_screen() == ui::Screen::NoVault)),
        // With no agent there is no log to load: Activity stays on its waiting screen.
        "absent" => {
            let mut walk =
                closed_walk("agent absent", |app| app.get_screen() == ui::Screen::AgentDown);
            walk[2].reached = |app| app.get_section() == ui::Section::Activity;
            Some(walk)
        }
        _ => None,
    }
}

/// The window over one fixture, with the channel its workers report to.
struct FixtureWindow<'display> {
    display: &'display HeadlessDisplay,
    fixture: String,
    window: AppWindow,
    shell: Rc<Shell>,
    events: Receiver<Event>,
}

impl<'display> FixtureWindow<'display> {
    fn open(display: &'display HeadlessDisplay, directory: &Path) -> Result<Self, String> {
        let fixture = directory
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let daemon: Arc<dyn Daemon> = Arc::new(FixtureDaemon::open(directory)?);
        let (sender, events) = mpsc::channel();
        let sink: EventSink = Arc::new(move |event: Event| {
            let _ = sender.send(event);
        });
        display.forget_windows();
        let model = AppModel::new(Box::new(SystemClipboard::new()));
        let (window, shell) = assemble(daemon, sink, model)?;
        shell.refresh();
        window.show().map_err(|error| {
            format!("(fixture {fixture}): expected the window shown | received: {error}")
        })?;
        Ok(Self { display, fixture, window, shell, events })
    }

    /// Hands the workers' results to the shell until `reached` holds.
    fn settle(&self, screen: &str, reached: fn(&App<'_>) -> bool) -> Result<(), String> {
        let started = Instant::now();
        loop {
            slint::platform::update_timers_and_animations();
            if reached(&self.window.global::<App>()) {
                return Ok(());
            }
            if started.elapsed() > PATIENCE {
                return Err(format!(
                    "(fixture {}, screen {screen}): expected the screen within {PATIENCE:?} \
                     | received: the window still elsewhere",
                    self.fixture
                ));
            }
            match self.events.recv_timeout(Duration::from_millis(5)) {
                Ok(event) => self.shell.apply(event),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!(
                        "(fixture {}, screen {screen}): expected the workers running \
                         | received: their channel closed",
                        self.fixture
                    ));
                }
            }
        }
    }

    /// Draws the window at each width; returns what went wrong.
    fn render_widths(&self, screen: &str) -> Vec<String> {
        let mut failures = Vec::new();
        for width in WIDTHS {
            let place = format!("(fixture {}, screen {screen}, {width} px wide)", self.fixture);
            enter(place.clone());
            match self.display.render(width, HEIGHT) {
                Ok(frame) if frame.foreground_pixels == 0 => failures.push(format!(
                    "{place}: expected a frame with something drawn | received: a blank frame"
                )),
                Ok(_) => {}
                Err(error) => failures.push(format!("{place}: {error}")),
            }
            for message in self.display.take_log() {
                failures
                    .push(format!("{place}: expected Slint to log nothing | received: {message}"));
            }
        }
        failures
    }

    fn walk(&self, steps: &[Step]) -> Result<Vec<String>, String> {
        let mut failures = Vec::new();
        for step in steps {
            enter(format!("(fixture {}, screen {})", self.fixture, step.screen));
            (step.act)(&self.window.global::<Actions>(), &self.window.global::<App>());
            self.settle(step.screen, step.reached)?;
            if step.render {
                failures.extend(self.render_widths(step.screen));
            }
        }
        Ok(failures)
    }
}

impl Drop for FixtureWindow<'_> {
    fn drop(&mut self) {
        // The shell holds the poller; dropping it ends the polling thread.
        SHELL.with(|cell| cell.replace(None));
    }
}

fn fixture_directories() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let mut directories: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap_or_else(|error| {
            panic!("(fixtures): expected {} | received: {error}", root.display())
        })
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.join("fixture.json").is_file())
        .collect();
    directories.sort();
    directories
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|text| (*text).to_owned()))
        .unwrap_or_else(|| "a panic without a message".to_owned())
}

/// One test for every fixture: Slint's platform is set once per thread, and one walk
/// keeps the whole run to a few seconds.
#[test]
fn every_screen_renders_on_every_fixture() {
    let display = HeadlessDisplay::install().unwrap_or_else(|error| panic!("{error}"));
    let mut failures = Vec::new();
    for directory in fixture_directories() {
        let name = directory.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let Some(steps) = walk_for(&name) else {
            failures.push(format!(
                "(fixture {name}): expected a walk for it in walk_for | received: none"
            ));
            continue;
        };
        enter(format!("(fixture {name}, opening)"));
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            FixtureWindow::open(&display, &directory)?.walk(&steps)
        }));
        match outcome {
            Ok(Ok(found)) => failures.extend(found),
            Ok(Err(error)) => failures.push(error),
            // Slint's state after a panic cannot be trusted: stop here.
            Err(payload) => {
                failures.push(format!(
                    "{}: expected no panic | received: {}",
                    PLACE.with_borrow(Clone::clone),
                    panic_text(payload.as_ref())
                ));
                break;
            }
        }
    }
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}
