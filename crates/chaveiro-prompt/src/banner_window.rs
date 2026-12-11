// SPDX-License-Identifier: GPL-3.0-or-later

//! The dialog's window while it is a banner: where it goes, how it is kept from taking the
//! keyboard, and how it comes back.
//!
//! While Windows Hello is up, the dialog is one slim strip at the top of the monitor of
//! Windows Hello's prompt. The prompt carries no message and opens over the dialog, so the
//! strip says who asked and why. The window is the dialog's own, not a second one: the same
//! controls, the same refusal that waits for Windows Hello and wins over it. When Windows
//! Hello returns, whatever it answered, the window gets back its size, its place and its
//! frame, and the keyboard if it had it.
//!
//! The prompt needs the keyboard (face recognition and the PIN are typed or looked at in it),
//! so the strip is non-activating: a click on its button reaches the dialog and activates
//! nothing.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use chaveiro_platform::screen::{self, Monitor, ScreenRect};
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

/// How long the banner keeps looking for the prompt. It shows within a second or three; one
/// that has not by now is not coming, and the banner stays where it is.
const FOLLOW_FOR: Duration = Duration::from_secs(10);

/// How long the banner keeps checking after it found the prompt: Slint applies the removal
/// of the frame on its own schedule, and the system forgets the mark when it does.
const FOLLOW_AFTER_FOUND: Duration = Duration::from_secs(1);

/// What the banner remembers to give the window back.
#[derive(Debug, Clone, Copy)]
struct Shown {
    /// Where the dialog was.
    restore_to: PhysicalPosition,
    /// Whether the dialog had the keyboard when the banner took its place.
    had_keyboard: bool,
    /// The monitor the banner is on.
    on_monitor: Option<ScreenRect>,
    /// Where the banner belongs. Taking the frame off makes the system keep the window's
    /// contents where they are, so the window moves by the frame's width; the banner puts
    /// itself back here at its next look.
    wanted: PhysicalPosition,
    started: Instant,
    /// When the prompt was first seen.
    prompt_seen_at: Option<Instant>,
}

/// The banner of one dialog: whether it is up and what it takes to put the dialog back.
pub(crate) struct Banner {
    desktop: Arc<dyn Desktop>,
    shown: Mutex<Option<Shown>>,
    /// Where the dialog goes when the frame is back, until it has been seen there.
    settling: Mutex<Option<PhysicalPosition>>,
}

/// What [`Banner::follow`] says about the next look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Follow {
    /// Look again after [`FOLLOW_EVERY`].
    Again,
    /// The banner has settled, or is gone: stop looking.
    Done,
}

impl Banner {
    pub(crate) fn new(desktop: Arc<dyn Desktop>) -> Self {
        Self { desktop, shown: Mutex::new(None), settling: Mutex::new(None) }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Option<Shown>> {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True while the window is a banner.
    pub(crate) fn is_shown(&self) -> bool {
        self.state().is_some()
    }

    /// Turns `window` into a banner saying `text`, at the top of the monitor of Windows
    /// Hello's prompt, or of the dialog while there is no prompt yet. Returns whether it did
    /// so just now: not when the window already is a banner, nor on a system that does not
    /// show one.
    pub(crate) fn enter(&self, window: &PromptWindow, text: &str, now: Instant) -> bool {
        if !self.desktop.shows_banner() {
            return false;
        }
        let mut state = self.state();
        if state.is_some() {
            return false;
        }
        // Read before the window changes: where the dialog was and whether it had the
        // keyboard are what [`Banner::leave`] gives back.
        let own = self.desktop.rect_of(window);
        let restore_to = self.desktop.position_of(window);
        let had_keyboard = self.desktop.has_keyboard();
        window.set_banner_text(text.into());
        window.set_banner_shown(true);
        let (on_monitor, wanted) = self.place(window, own).unzip();
        self.desktop.set_no_activate(window, true);
        *state = Some(Shown {
            restore_to,
            had_keyboard,
            on_monitor,
            wanted: wanted.unwrap_or(restore_to),
            started: now,
            prompt_seen_at: None,
        });
        true
    }

    /// Moves the banner to the top center of the work area of the monitor that holds the
    /// prompt, or `own` when there is none. Returns that monitor's bounds and the place.
    fn place(
        &self,
        window: &PromptWindow,
        own: ScreenRect,
    ) -> Option<(ScreenRect, PhysicalPosition)> {
        let monitors = self.desktop.monitors();
        let places: Vec<ScreenRect> = self.desktop.prompt_rect().into_iter().chain([own]).collect();
        let monitor = screen::monitor_for(&monitors, &places)?;
        let (x, y) = monitor.work.banner_position(window.get_banner_width());
        let place = PhysicalPosition::new(x, y);
        self.desktop.move_to(window, place);
        Some((monitor.bounds, place))
    }

    /// One look while the banner settles: keeps the window non-activating, and moves it to
    /// the prompt's monitor once the prompt shows up on another one than the banner's.
    pub(crate) fn follow(&self, window: &PromptWindow, now: Instant) -> Follow {
        let mut state = self.state();
        let Some(shown) = state.as_mut() else { return Follow::Done };
        // Slint removes the window's frame at its next frame, and the system then forgets
        // the mark: set again, which changes nothing when it is still there.
        self.desktop.set_no_activate(window, true);
        if shown.prompt_seen_at.is_none()
            && let Some(prompt) = self.desktop.prompt_rect()
        {
            shown.prompt_seen_at = Some(now);
            let monitors = self.desktop.monitors();
            let own = self.desktop.rect_of(window);
            let target =
                screen::monitor_for(&monitors, &[prompt, own]).map(|monitor| monitor.bounds);
            if target.is_some()
                && target != shown.on_monitor
                && let Some((monitor, place)) = self.place(window, own)
            {
                (shown.on_monitor, shown.wanted) = (Some(monitor), place);
            }
        }
        if self.desktop.position_of(window) != shown.wanted {
            self.desktop.move_to(window, shown.wanted);
        }
        let since_start = now.saturating_duration_since(shown.started);
        let found_and_checked = shown
            .prompt_seen_at
            .is_some_and(|seen| now.saturating_duration_since(seen) >= FOLLOW_AFTER_FOUND);
        if found_and_checked || since_start >= FOLLOW_FOR { Follow::Done } else { Follow::Again }
    }

    /// Gives `window` back its frame, its size and its place. Returns whether the dialog had
    /// the keyboard before it was a banner, or `None` when it was not one.
    pub(crate) fn leave(&self, window: &PromptWindow) -> Option<bool> {
        let shown = self.state().take()?;
        window.set_banner_shown(false);
        self.desktop.set_no_activate(window, false);
        self.desktop.move_to(window, shown.restore_to);
        *self.settling.lock().unwrap_or_else(PoisonError::into_inner) = Some(shown.restore_to);
        Some(shown.had_keyboard)
    }

    /// One look after the dialog came back: puts it where it was if the frame, which Slint
    /// puts back after the window was moved, shifted it. Returns whether to look again.
    pub(crate) fn settle(&self, window: &PromptWindow, looks_left: u32) -> Follow {
        let mut settling = self.settling.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(place) = *settling else { return Follow::Done };
        if self.desktop.position_of(window) != place {
            self.desktop.move_to(window, place);
        }
        if looks_left <= 1 || self.is_shown() {
            *settling = None;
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

/// A desktop the tests move windows on: one monitor unless a test lists others, a prompt that
/// is not on screen unless a test puts it there, and a record of what the banner asked.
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
                prompt: None,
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
