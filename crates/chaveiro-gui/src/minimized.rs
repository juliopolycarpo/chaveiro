// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the window is minimized, decided from what the windowing system reported.
//!
//! The window cannot ask Slint: `slint::Window::is_minimized` is a flag Slint writes after
//! the event callback returns, so inside the callback it holds the state from before the
//! event, one step behind. The callback asks winit itself, whose answer is live on Windows,
//! and falls back on what the event says where winit has none (Wayland answers `None`; X11
//! sends nothing on a minimize).
//!
//! A minimize that goes unseen leaves the countdowns running, which is what a window did
//! before the state existed. A restore that goes unseen would freeze them, so every signal
//! that proves the window is on screen clears the state.

/// What happened to the window, reduced to what decides whether it is minimized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowSignal {
    /// The window got or lost the keyboard.
    Focused(bool),
    /// The window's size changed to `width` by `height` physical pixels. Windows reports a
    /// minimize as a resize to nothing.
    Resized {
        /// The new width.
        width: u32,
        /// The new height.
        height: u32,
    },
    /// The system says the window is covered or uncovered; macOS sends it on a minimize.
    Occluded,
    /// Anything else: pointer, keys, redraws.
    Other,
}

/// The minimized state `signal` sets, or `None` when it says nothing about it.
/// `winit_minimized` is winit's own answer, read after the event arrived, and is `false`
/// where winit has none.
#[must_use]
pub const fn minimized_after(signal: WindowSignal, winit_minimized: bool) -> Option<bool> {
    match signal {
        // A window that has the keyboard is on screen; losing it, which minimizing also
        // does, proves nothing either way.
        WindowSignal::Focused(true) => Some(false),
        WindowSignal::Focused(false) | WindowSignal::Other => None,
        WindowSignal::Resized { width: 0, .. } | WindowSignal::Resized { height: 0, .. } => {
            Some(true)
        }
        WindowSignal::Resized { .. } | WindowSignal::Occluded => Some(winit_minimized),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: WindowSignal = WindowSignal::Resized { width: 1040, height: 680 };
    const NOTHING: WindowSignal = WindowSignal::Resized { width: 0, height: 0 };

    #[test]
    fn each_signal_sets_the_state_it_proves_and_none_other() {
        for (signal, winit_minimized, expected) in [
            (WindowSignal::Focused(true), false, Some(false)),
            // Winit still saying minimized does not outweigh a window that has the keyboard.
            (WindowSignal::Focused(true), true, Some(false)),
            (WindowSignal::Focused(false), true, None),
            (WindowSignal::Focused(false), false, None),
            (WindowSignal::Other, true, None),
            (NOTHING, false, Some(true)),
            (WindowSignal::Resized { width: 0, height: 680 }, false, Some(true)),
            (WindowSignal::Resized { width: 1040, height: 0 }, false, Some(true)),
            (SIZE, false, Some(false)),
            (SIZE, true, Some(true)),
            (WindowSignal::Occluded, true, Some(true)),
            (WindowSignal::Occluded, false, Some(false)),
        ] {
            let received = minimized_after(signal, winit_minimized);
            assert_eq!(
                received, expected,
                "({signal:?}, winit says minimized: {winit_minimized}): expected the state {expected:?} | received: {received:?}"
            );
        }
    }

    /// Folds `steps` over the state as the window's hook does: a signal that sets nothing
    /// leaves it alone.
    fn state_after(start: bool, steps: &[(WindowSignal, bool)]) -> bool {
        steps.iter().fold(start, |state, (signal, winit_minimized)| {
            minimized_after(*signal, *winit_minimized).unwrap_or(state)
        })
    }

    #[test]
    fn a_window_restored_after_a_minimize_is_not_minimized_on_windows() {
        // Windows: focus goes, the size goes to nothing; later the size comes back with
        // winit reading the window as not minimized, then the keyboard returns.
        let minimize = [(WindowSignal::Focused(false), true), (NOTHING, true)];
        let restore = [(SIZE, false), (WindowSignal::Focused(true), false)];
        assert!(state_after(false, &minimize), "(after the minimize): expected minimized");
        assert!(
            !state_after(true, &restore),
            "(after the restore): expected not minimized | received: minimized"
        );
    }

    #[test]
    fn a_restore_that_sends_only_the_keyboard_back_still_clears_the_state() {
        // A platform that reports no minimize and no restore size: the keyboard is the one
        // proof the window is up, and it must not leave the state stuck.
        assert!(
            !state_after(true, &[(WindowSignal::Focused(true), false)]),
            "(focus after a minimize): expected not minimized | received: minimized"
        );
    }

    #[test]
    fn a_platform_that_never_reports_a_minimize_never_reads_as_minimized() {
        // X11 sends nothing and Wayland has no answer (read as false): the window keeps
        // running its countdowns, as before the state existed.
        let signals =
            [SIZE, WindowSignal::Occluded, WindowSignal::Focused(false), WindowSignal::Other];
        let steps: Vec<_> = signals.iter().map(|signal| (*signal, false)).collect();
        assert!(
            !state_after(false, &steps),
            "(signals with no minimize in them): expected not minimized | received: minimized"
        );
    }
}
