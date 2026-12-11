// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog's window while it is a banner: where it goes, how it is kept from taking the
//! keyboard, and how it comes back.
//!
//! While Windows Hello is up, the dialog is one slim strip on the monitor of Windows Hello's
//! prompt, clear of the prompt. The prompt carries no message and opens over the dialog, so
//! the strip says who asked and why. The window is the dialog's own, not a second one: the
//! same controls, the same refusal that waits for Windows Hello and wins over it. It becomes
//! a strip only once the prompt is on screen, because Windows centers the prompt on the
//! window it is asked over and would open it over a strip. When Windows Hello returns,
//! whatever it answered, the window gets back its size, its place and its frame, and the
//! keyboard if it had it.
//!
//! The prompt needs the keyboard (face recognition and the PIN are typed or looked at in it),
//! so the strip is non-activating: a click on its button reaches the dialog and activates
//! nothing.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use chaveiro_platform::screen::{self, Monitor, ScreenRect};
use chaveiro_prompt::banner as banner_words;
use chaveiro_prompt_proto::{PromptRequest, QuickUnlockMode};
use slint::{ComponentHandle, PhysicalPosition};

use crate::ui::PromptWindow;

/// How the dialog sees and moves the desktop, so the tests can replace the desktop with a
/// fake of their own.
pub(crate) trait Desktop: Send + Sync {
    /// Whether the dialog turns into a banner at all. Windows Hello runs only on Windows, so
    /// elsewhere the dialog stays as it is.
    fn shows_banner(&self) -> bool;

    /// The monitors of the desktop.
    fn monitors(&self) -> Vec<Monitor>;

    /// Where the Windows Hello prompt is on screen, if it is.
    fn prompt_rect(&self) -> Option<ScreenRect>;

    /// Where `window` is, as the rectangle it covers.
    fn rect_of(&self, window: &PromptWindow) -> ScreenRect;

    /// The top-left corner of `window`, as the system reports it.
    fn position_of(&self, window: &PromptWindow) -> PhysicalPosition;

    /// Moves `window` to `position`.
    fn move_to(&self, window: &PromptWindow, position: PhysicalPosition);

    /// Marks `window` so that a click or the system never makes it the active window, or
    /// clears the mark.
    fn set_no_activate(&self, window: &PromptWindow, no_activate: bool);

    /// Whether `window` has the keyboard.
    fn has_keyboard(&self) -> bool;

    /// Gives the keyboard to the dialog's window.
    fn take_keyboard(&self);
}

/// The real desktop.
pub(crate) struct SystemDesktop;

impl Desktop for SystemDesktop {
    fn shows_banner(&self) -> bool {
        cfg!(windows)
    }

    fn monitors(&self) -> Vec<Monitor> {
        screen::monitors()
    }

    fn prompt_rect(&self) -> Option<ScreenRect> {
        chaveiro_platform::hello::prompt_rect()
    }

    fn rect_of(&self, window: &PromptWindow) -> ScreenRect {
        let (position, size) = (window.window().position(), window.window().size());
        ScreenRect { x: position.x, y: position.y, width: size.width, height: size.height }
    }

    fn position_of(&self, window: &PromptWindow) -> PhysicalPosition {
        window.window().position()
    }

    fn move_to(&self, window: &PromptWindow, position: PhysicalPosition) {
        window.window().set_position(position);
    }

    fn set_no_activate(&self, window: &PromptWindow, no_activate: bool) {
        if let Some(handle) = crate::window_handle(window) {
            let _ = screen::set_no_activate(handle, no_activate);
        }
    }

    fn has_keyboard(&self) -> bool {
        screen::has_keyboard()
    }

    fn take_keyboard(&self) {
        let _ = screen::take_keyboard();
    }
}

/// How often the banner looks for Windows Hello's prompt, and makes sure it is still
/// non-activating, while it settles.
pub(crate) const FOLLOW_EVERY: Duration = Duration::from_millis(150);

/// How many looks, [`FOLLOW_EVERY`] apart, the dialog gets after it came back to see that it
/// is where it was: Slint puts the frame back at its next frame, after the window was moved.
pub(crate) const SETTLE_LOOKS: u32 = 4;

/// How long the banner waits for the prompt to show before it gives up and leaves the dialog
/// as it is. Windows Hello's prompt shows within a second or three; a camera that is slow to
/// start takes longer.
const FOLLOW_FOR: Duration = Duration::from_secs(30);

/// How long the banner keeps checking after the dialog became a strip: Slint applies the
/// removal of the frame on its own schedule, and the system forgets the mark when it does.
const FOLLOW_AFTER_STRIP: Duration = Duration::from_secs(1);

/// The widest the strip is, in logical pixels, on a display that is wide enough. Matches the
/// default of `banner-max-width` in the window.
const WIDEST: f32 = 960.0;

/// The strip's height in logical pixels: `banner-height` in the window.
const HEIGHT: f32 = 48.0;

/// What the window's controls around the line take, in logical pixels: `banner-chrome` in
/// the window.
const CHROME: f32 = 180.0;

/// How many logical pixels a column of the line takes, for working out how many columns a
/// strip holds. Wide enough for the fonts the dialog uses (Segoe UI takes about 6.3, DejaVu
/// Sans about 7.2); the window elides what still does not fit.
const PIXELS_PER_COLUMN: f32 = 7.5;

/// What the banner says, as the request words it for a given number of columns.
#[derive(Clone)]
pub(crate) struct Words {
    request: PromptRequest,
    mode: QuickUnlockMode,
}

impl Words {
    pub(crate) fn new(request: &PromptRequest, mode: QuickUnlockMode) -> Self {
        Self { request: request.clone(), mode }
    }

    /// The line for a strip of `columns` columns.
    fn text(&self, columns: usize) -> String {
        banner_words::text_within(&self.request, self.mode, columns)
    }
}

/// What the banner remembers of a check that waits, to give the window back.
struct Check {
    /// Where the dialog was.
    restore_to: PhysicalPosition,
    /// Whether the dialog had the keyboard when the check started.
    had_keyboard: bool,
    started: Instant,
    words: Words,
}

/// The window while it is a strip.
struct Strip {
    /// Where the strip belongs. Taking the frame off makes the system keep the window's
    /// contents where they are, so the window moves by the frame's width; the banner puts
    /// itself back here at its next look.
    wanted: PhysicalPosition,
    /// The monitor the strip is on, and the prompt it keeps clear of.
    monitor: Option<Monitor>,
    prompt: ScreenRect,
    since: Instant,
}

#[derive(Default)]
struct Inner {
    /// A check that waits, from its start to its end.
    check: Option<Check>,
    /// The strip, from the moment the prompt is on screen until the check ends.
    strip: Option<Strip>,
    /// A line that replaces the request's own: a refusal that waits for Windows Hello.
    said: Option<String>,
    /// Where the dialog goes when the frame is back, until it has been seen there.
    settling: Option<PhysicalPosition>,
}

/// The banner of one dialog: what it knows of the check that waits, and what it takes to put
/// the dialog back.
///
/// The dialog stays as it is, at its size and place, until Windows Hello's prompt is on
/// screen: Windows centers the prompt on the window it is asked over, so a strip placed
/// before that would have the prompt open over it. Only then does the window become a strip,
/// clear of the prompt's rectangle.
pub(crate) struct Banner {
    desktop: Arc<dyn Desktop>,
    inner: Mutex<Inner>,
}

/// What [`Banner::follow`] says about the next look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Follow {
    /// Look again after [`FOLLOW_EVERY`].
    Again,
    /// The banner has settled, or is gone: stop looking.
    Done,
}

/// What [`Banner::leave`] says about the check that ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Left {
    /// Whether the dialog had the keyboard before the check started.
    pub(crate) had_keyboard: bool,
    /// Whether the window was a strip, and so had to be given back.
    pub(crate) was_strip: bool,
}

impl Banner {
    pub(crate) fn new(desktop: Arc<dyn Desktop>) -> Self {
        Self { desktop, inner: Mutex::new(Inner::default()) }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True while the window is a strip.
    #[cfg(test)]
    pub(crate) fn is_shown(&self) -> bool {
        self.state().strip.is_some()
    }

    /// True from the start of a check, while the banner waits for its prompt or shows.
    #[cfg(test)]
    pub(crate) fn is_watching(&self) -> bool {
        self.state().check.is_some()
    }

    /// Notes that a check starts: where the dialog is and whether it has the keyboard, which
    /// [`Banner::leave`] gives back. Changes nothing on screen. Returns whether the banner
    /// will look for the prompt: not when one is on already, nor on a system that shows no
    /// banner.
    pub(crate) fn start(&self, window: &PromptWindow, words: Words, now: Instant) -> bool {
        if !self.desktop.shows_banner() {
            return false;
        }
        let mut state = self.state();
        if state.check.is_some() {
            return false;
        }
        // A look that was to put the dialog back after the last check has no business with
        // this one.
        state.settling = None;
        state.said = None;
        state.check = Some(Check {
            restore_to: self.desktop.position_of(window),
            had_keyboard: self.desktop.has_keyboard(),
            started: now,
            words,
        });
        true
    }

    /// One look while a check waits. Before the prompt is on screen it looks for it, and
    /// turns the window into a strip once it is. Afterwards it keeps the window
    /// non-activating and in its place for a moment.
    pub(crate) fn follow(&self, window: &PromptWindow, now: Instant) -> Follow {
        let mut state = self.state();
        let state = &mut *state;
        let Some(check) = state.check.as_ref() else { return Follow::Done };
        let Some(strip) = state.strip.as_mut() else {
            if let Some(prompt) = self.desktop.prompt_rect() {
                state.strip = Some(self.raise(window, check, state.said.as_deref(), prompt, now));
                return Follow::Again;
            }
            let waited = now.saturating_duration_since(check.started);
            return if waited >= FOLLOW_FOR { Follow::Done } else { Follow::Again };
        };
        // Slint removes the window's frame at its next frame, and the system then forgets
        // the mark: set again, which changes nothing when it is still there.
        self.desktop.set_no_activate(window, true);
        if self.desktop.position_of(window) != strip.wanted {
            self.desktop.move_to(window, strip.wanted);
        }
        if now.saturating_duration_since(strip.since) >= FOLLOW_AFTER_STRIP {
            Follow::Done
        } else {
            Follow::Again
        }
    }

    /// Turns `window` into a strip saying what `check` is for (or `said`), on the monitor
    /// of `prompt`, clear of it.
    fn raise(
        &self,
        window: &PromptWindow,
        check: &Check,
        said: Option<&str>,
        prompt: ScreenRect,
        now: Instant,
    ) -> Strip {
        let own = self.desktop.rect_of(window);
        let monitors = self.desktop.monitors();
        let monitor = screen::monitor_for(&monitors, &[prompt, own]).copied();
        // No wider than the monitor's work area less a margin on each side.
        let widest = monitor.map_or(WIDEST, |monitor| {
            WIDEST.min((monitor.work.logical_width() - 2.0 * screen::BANNER_TOP_GAP).max(0.0))
        });
        let columns = ((widest - CHROME) / PIXELS_PER_COLUMN).max(0.0).floor();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a few dozen columns, never negative"
        )]
        let columns = columns as usize;
        window.set_banner_max_width(widest);
        let text = said.map_or_else(|| check.words.text(columns), str::to_owned);
        window.set_banner_text(text.as_str().into());
        window.set_banner_shown(true);
        let wanted = self.put(window, monitor.as_ref(), &prompt);
        self.desktop.set_no_activate(window, true);
        Strip { wanted, monitor, prompt, since: now }
    }

    /// Moves the strip to its place on `monitor`, clear of `prompt`, and returns the place.
    /// Without a monitor to go by, it stays where it is.
    fn put(
        &self,
        window: &PromptWindow,
        monitor: Option<&Monitor>,
        prompt: &ScreenRect,
    ) -> PhysicalPosition {
        let Some(monitor) = monitor else { return self.desktop.position_of(window) };
        let place = monitor.work.banner_place(window.get_banner_width(), HEIGHT, Some(prompt));
        if !place.clear {
            // A prompt that fills the area leaves nowhere to go: the strip stays on top of it
            // at the top of the area, where the line can still be read.
            eprintln!(
                "chaveiro-prompt: (banner): expected a place clear of the Windows Hello prompt \
                 at {prompt:?} | received: none, so the banner stays at the top of {:?}",
                monitor.work
            );
        }
        let position = PhysicalPosition::new(place.x, place.y);
        self.desktop.move_to(window, position);
        position
    }

    /// Says `text` in place of the request's line: a refusal that waits for Windows Hello.
    /// The strip's width follows its line, so it is centered again and marked again; a
    /// strip that is not up yet says it when it is.
    pub(crate) fn say(&self, window: &PromptWindow, text: &str) {
        let mut state = self.state();
        state.said = Some(text.to_owned());
        let Some(strip) = state.strip.as_mut() else { return };
        window.set_banner_text(text.into());
        strip.wanted = self.put(window, strip.monitor.as_ref(), &strip.prompt);
        // Resizing can have the system forget the mark, and the line is shorter now.
        self.desktop.set_no_activate(window, true);
    }

    /// Ends the check's banner: gives `window` back its frame, its size and its place if it
    /// was a strip. `None` when no check was waiting.
    pub(crate) fn leave(&self, window: &PromptWindow) -> Option<Left> {
        let mut state = self.state();
        let check = state.check.take()?;
        state.said = None;
        let was_strip = state.strip.take().is_some();
        if was_strip {
            window.set_banner_shown(false);
            self.desktop.set_no_activate(window, false);
            self.desktop.move_to(window, check.restore_to);
            state.settling = Some(check.restore_to);
        }
        Some(Left { had_keyboard: check.had_keyboard, was_strip })
    }

    /// One look after the dialog came back: puts it where it was if the frame, which Slint
    /// puts back after the window was moved, shifted it. Returns whether to look again. A
    /// check that started since has the window to itself.
    pub(crate) fn settle(&self, window: &PromptWindow, looks_left: u32) -> Follow {
        let mut state = self.state();
        let Some(place) = state.settling else { return Follow::Done };
        if state.check.is_some() {
            state.settling = None;
            return Follow::Done;
        }
        if self.desktop.position_of(window) != place {
            self.desktop.move_to(window, place);
        }
        if looks_left <= 1 {
            state.settling = None;
            return Follow::Done;
        }
        Follow::Again
    }

    /// Gives the keyboard back to `window`, which has to stay on screen: the user typed the
    /// password into a field there. Windows hands the keyboard to the program the user was in
    /// before when the prompt closes, so without this the password would go to that program.
    pub(crate) fn regain_keyboard(&self, window: &PromptWindow, had_keyboard: bool) {
        if had_keyboard && window.window().is_visible() {
            self.desktop.take_keyboard();
        }
    }
}

/// A desktop the tests move windows on: one monitor unless a test lists others, a prompt in
/// the middle of it unless a test takes it away, and a record of what the banner asked.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;

    /// What the fake desktop holds and has been asked.
    pub(crate) struct State {
        pub(crate) shows_banner: bool,
        pub(crate) monitors: Vec<Monitor>,
        pub(crate) prompt: Option<ScreenRect>,
        /// Where the dialog's window is.
        pub(crate) position: PhysicalPosition,
        /// Whether the window has the mark that keeps it from being activated.
        pub(crate) no_activate: bool,
        /// Each mark or clear the banner asked for, in order.
        pub(crate) no_activate_asks: Vec<bool>,
        /// Whether the window has the keyboard.
        pub(crate) keyboard: bool,
        /// How many times the banner asked to take the keyboard.
        pub(crate) keyboard_taken: usize,
        /// Each place the banner moved the window to, in order.
        pub(crate) moves: Vec<PhysicalPosition>,
    }

    /// The desktop of a test, shared between the dialog and the test.
    #[derive(Clone)]
    pub(crate) struct FakeDesktop(pub(crate) Arc<Mutex<State>>);

    /// A monitor with a 40-pixel taskbar along its bottom edge.
    pub(crate) fn monitor(x: i32, y: i32, width: u32, height: u32, scale: f32) -> Monitor {
        let bounds = ScreenRect { x, y, width, height };
        let work = screen::WorkArea { x, y, width, height: height - 40, scale };
        Monitor { bounds, work, primary: x == 0 && y == 0 }
    }

    impl Default for FakeDesktop {
        fn default() -> Self {
            Self(Arc::new(Mutex::new(State {
                shows_banner: true,
                monitors: vec![monitor(0, 0, 1920, 1080, 1.0)],
                prompt: Some(ScreenRect { x: 660, y: 300, width: 600, height: 400 }),
                position: PhysicalPosition::new(700, 300),
                no_activate: false,
                no_activate_asks: Vec::new(),
                keyboard: true,
                keyboard_taken: 0,
                moves: Vec::new(),
            })))
        }
    }

    impl FakeDesktop {
        pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl Desktop for FakeDesktop {
        fn shows_banner(&self) -> bool {
            self.state().shows_banner
        }

        fn monitors(&self) -> Vec<Monitor> {
            self.state().monitors.clone()
        }

        fn prompt_rect(&self) -> Option<ScreenRect> {
            self.state().prompt
        }

        fn rect_of(&self, window: &PromptWindow) -> ScreenRect {
            let (position, size) = (self.state().position, window.window().size());
            ScreenRect { x: position.x, y: position.y, width: size.width, height: size.height }
        }

        fn position_of(&self, _window: &PromptWindow) -> PhysicalPosition {
            self.state().position
        }

        fn move_to(&self, _window: &PromptWindow, position: PhysicalPosition) {
            let mut state = self.state();
            state.position = position;
            state.moves.push(position);
        }

        fn set_no_activate(&self, _window: &PromptWindow, no_activate: bool) {
            let mut state = self.state();
            state.no_activate = no_activate;
            state.no_activate_asks.push(no_activate);
        }

        fn has_keyboard(&self) -> bool {
            self.state().keyboard
        }

        fn take_keyboard(&self) {
            let mut state = self.state();
            state.keyboard = true;
            state.keyboard_taken += 1;
        }
    }
}
