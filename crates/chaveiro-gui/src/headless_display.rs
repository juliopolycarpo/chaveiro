// SPDX-License-Identifier: GPL-3.0-or-later

//! A display for tests: Slint draws into memory with its software renderer, so a window
//! renders with no screen, on CI as anywhere else.
//!
//! Both window executables test with this file: `chaveiro-prompt` includes it by path,
//! because a test helper is not worth a crate of its own.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use slint::PhysicalSize;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType, Rgb565Pixel};
use slint::platform::{Platform, WindowAdapter};

/// What the platform keeps for the test: the windows it made and what Slint logged.
#[derive(Default)]
struct DisplayState {
    windows: Vec<Rc<MinimalSoftwareWindow>>,
    log: Vec<String>,
}

/// The Slint platform of a test thread.
struct HeadlessPlatform {
    state: Rc<RefCell<DisplayState>>,
    started: Instant,
}

impl Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        self.state.borrow_mut().windows.push(Rc::clone(&window));
        Ok(window)
    }

    fn duration_since_start(&self) -> Duration {
        self.started.elapsed()
    }

    // Slint reports what is not a panic, such as a binding loop it resolved, through here
    // rather than stderr; the tests fail on any of it.
    fn debug_log(&self, arguments: core::fmt::Arguments<'_>) {
        self.state.borrow_mut().log.push(arguments.to_string());
    }
}

thread_local! {
    /// Slint's platform belongs to a thread and is set once: `cargo test` runs several
    /// tests on one thread pool, nextest one per process. Each thread installs it at most
    /// once and keeps it here.
    static DISPLAY: RefCell<Option<Rc<RefCell<DisplayState>>>> = const { RefCell::new(None) };
}

/// One frame, as the software renderer drew it.
pub(crate) struct RenderedFrame {
    /// Pixels of another colour than the top left corner's, which is the background.
    pub(crate) foreground_pixels: usize,
    /// A hash of every pixel: two frames with the same fingerprint drew the same picture.
    #[allow(
        dead_code,
        reason = "chaveiro-prompt compiles this file too, and its tests never compare frames"
    )]
    pub(crate) fingerprint: u64,
}

/// The in-memory display of this thread.
pub(crate) struct HeadlessDisplay {
    state: Rc<RefCell<DisplayState>>,
}

impl HeadlessDisplay {
    /// Installs the display as this thread's Slint platform, or returns the one already
    /// installed.
    pub(crate) fn install() -> Result<Self, String> {
        let state = DISPLAY.with(|cell| -> Result<_, String> {
            if let Some(state) = cell.borrow().as_ref() {
                return Ok(Rc::clone(state));
            }
            let state = Rc::new(RefCell::new(DisplayState::default()));
            let platform = HeadlessPlatform { state: Rc::clone(&state), started: Instant::now() };
            slint::platform::set_platform(Box::new(platform)).map_err(|error| {
                format!("(headless platform): expected it installed | received: {error}")
            })?;
            cell.replace(Some(Rc::clone(&state)));
            Ok(state)
        })?;
        Ok(Self { state })
    }

    /// Takes what Slint logged since the last call.
    pub(crate) fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut self.state.borrow_mut().log)
    }

    /// Forgets the windows made so far, so the next render draws the next one made.
    pub(crate) fn forget_windows(&self) {
        self.state.borrow_mut().windows.clear();
    }

    /// Resizes the newest window to `width` by `height` and draws a whole frame of it.
    pub(crate) fn render(&self, width: u32, height: u32) -> Result<RenderedFrame, String> {
        let window = self.state.borrow().windows.last().cloned().ok_or_else(|| {
            "(headless display): expected a window to render | received: none made".to_owned()
        })?;
        window.set_size(PhysicalSize::new(width, height));
        slint::platform::update_timers_and_animations();
        window.request_redraw();
        let stride = usize::try_from(width).unwrap_or(usize::MAX);
        let mut pixels = vec![Rgb565Pixel(0); stride * usize::try_from(height).unwrap_or(0)];
        let drawn = window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, stride);
        });
        if !drawn {
            return Err("(headless display): expected a frame drawn | received: none".to_owned());
        }
        let background = pixels.first().map_or(0, |pixel| pixel.0);
        let foreground_pixels = pixels.iter().filter(|pixel| pixel.0 != background).count();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        for pixel in &pixels {
            std::hash::Hash::hash(&pixel.0, &mut hasher);
        }
        Ok(RenderedFrame { foreground_pixels, fingerprint: std::hash::Hasher::finish(&hasher) })
    }
}
